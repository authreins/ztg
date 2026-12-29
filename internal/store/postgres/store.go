package postgres

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/authreins/ztg/internal/audit"
	"github.com/authreins/ztg/internal/auth"
	"github.com/authreins/ztg/internal/engine"
	"github.com/authreins/ztg/internal/store/postgres/sqlcgen"
	"github.com/authreins/ztg/internal/tenant"
	"github.com/authreins/ztg/pkg/contracts"
)

var (
	ErrSlugTaken      = errors.New("tenant slug is already taken")
	ErrTenantNotFound = errors.New("tenant not found")
	// ErrNotInDoubt means a reservation is unknown, or its outcome is already settled.
	ErrNotInDoubt = errors.New("reservation is not in doubt")
	// ErrNotPending means an approval is unknown, answered already or expired.
	ErrNotPending = errors.New("approval is not pending")
	// ErrPermanent means a kill-switch cannot be turned off again.
	ErrPermanent  = errors.New("a revoked token cannot be restored")
	ErrPackExists = errors.New("a policy pack with this name already exists")
	// ErrNoPolicy means the tenant has never published a policy.
	ErrNoPolicy = errors.New("no policy is published")
	// ErrUnsafeRole means the connection would ignore row-level security.
	ErrUnsafeRole = errors.New("database role bypasses row-level security")
)

// Store reads and writes one tenant's data at a time, as the ztg_app role.
type Store struct{ pool *pgxpool.Pool }

// Open connects as ztg_app. It refuses a role that would bypass row-level security.
func Open(ctx context.Context, url string) (*Store, error) {
	pool, err := connect(ctx, url)
	if err != nil {
		return nil, err
	}
	return &Store{pool}, nil
}

func (s *Store) Close() { s.pool.Close() }

func connect(ctx context.Context, url string) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, fmt.Errorf("connect to Postgres: %w", err)
	}
	cfg.AfterConnect = func(_ context.Context, c *pgx.Conn) error {
		// Otherwise times arrive in the server's own time zone.
		c.TypeMap().RegisterType(&pgtype.Type{Name: "timestamptz", OID: pgtype.TimestamptzOID, Codec: &pgtype.TimestamptzCodec{ScanLocation: time.UTC}})
		return nil
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("connect to Postgres: %w", err)
	}
	unsafe := true
	err = pool.QueryRow(ctx, "SELECT rolsuper OR rolbypassrls FROM pg_catalog.pg_roles WHERE rolname = current_user").Scan(&unsafe)
	if err != nil {
		pool.Close()
		return nil, fmt.Errorf("connect to Postgres: %w", err)
	}
	if unsafe {
		pool.Close()
		return nil, ErrUnsafeRole
	}
	return pool, nil
}

// InTenant runs fn in one transaction that sees only the context's tenant. It commits
// if fn returns nil.
func (s *Store) InTenant(ctx context.Context, fn func(id contracts.TenantID, q *sqlcgen.Queries) error) error {
	id, err := tenant.FromContext(ctx)
	if err != nil {
		return err
	}
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// The same as SET LOCAL, which takes no parameters.
		if _, err := tx.Exec(ctx, "SELECT set_config('app.current_tenant_id', $1, true)", id.String()); err != nil {
			return fmt.Errorf("set tenant: %w", err)
		}
		return fn(id, sqlcgen.New(tx))
	})
}

// CreateTenant adds a tenant with an empty policy and audit chain. When several
// replicas create the same slug at once, one succeeds and the rest get ErrSlugTaken.
func (s *Store) CreateTenant(ctx context.Context, slug, name string) (contracts.TenantID, error) {
	id := contracts.NewTenantID()
	err := s.InTenant(tenant.NewContext(ctx, id), func(id contracts.TenantID, q *sqlcgen.Queries) error {
		if err := q.InsertTenant(ctx, sqlcgen.InsertTenantParams{ID: id, Slug: slug, Name: name}); err != nil {
			return err
		}
		if err := q.InsertPolicyState(ctx, id); err != nil {
			return err
		}
		return q.InsertAuditHead(ctx, id)
	})
	if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.ConstraintName == "tenants_slug_key" {
		return contracts.TenantID{}, ErrSlugTaken
	}
	if err != nil {
		return contracts.TenantID{}, fmt.Errorf("create tenant: %w", err)
	}
	return id, nil
}

// Tenant is all that can be read about a tenant before anyone has signed in.
type Tenant struct {
	ID     contracts.TenantID
	Slug   string
	Status string
}

// LookupTenant finds a tenant by slug. It is the only read that needs no tenant in the
// context. The caller must check Status.
func (s *Store) LookupTenant(ctx context.Context, slug string) (Tenant, error) {
	var t Tenant
	err := s.pool.QueryRow(ctx, "SELECT tenant_id, slug, status FROM public.lookup_tenant($1)", slug).Scan(&t.ID, &t.Slug, &t.Status)
	if errors.Is(err, pgx.ErrNoRows) {
		return Tenant{}, ErrTenantNotFound
	}
	if err != nil {
		return Tenant{}, fmt.Errorf("look up tenant: %w", err)
	}
	return t, nil
}

// CopyTemplate gives the tenant its own copy of a starter pack, which it may then edit.
func (s *Store) CopyTemplate(ctx context.Context, name string, source []byte) (contracts.PackID, error) {
	packID := contracts.NewPackID()
	sum := sha256.Sum256(source)
	err := s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		return q.InsertTemplateCopy(ctx, sqlcgen.InsertTemplateCopyParams{
			TenantID: id, ID: packID, Template: name, SourceYaml: string(source), TemplateSha256: hex.EncodeToString(sum[:]),
		})
	})
	if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.ConstraintName == "policy_packs_tenant_id_name_key" {
		return contracts.PackID{}, ErrPackExists
	}
	if err != nil {
		return contracts.PackID{}, fmt.Errorf("copy starter pack: %w", err)
	}
	return packID, nil
}

// Publication says how a policy version came about.
type Publication struct {
	// By is zero if nobody signed in for it.
	By contracts.UserID
	// Restores is the older version that a rollback brings back, or zero.
	Restores int64
}

// PublishPolicy makes the next policy version active and queues it for the runtimes, in
// one transaction. build gets the new version number and returns the signed bundle and
// the ID of the key that signed it. Publishes of one tenant wait for each other.
func (s *Store) PublishPolicy(ctx context.Context, p Publication, build func(q *sqlcgen.Queries, version int64) (contracts.SignedBundle, string, error)) (int64, error) {
	var version int64
	err := s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		active, err := q.LockPolicyState(ctx, id)
		if err != nil {
			return fmt.Errorf("lock policy state: %w", err)
		}
		version = active + 1
		signed, kid, err := build(q, version)
		if err != nil {
			return err
		}
		var b contracts.PolicyBundle
		if err := json.Unmarshal(signed.Payload, &b); err != nil {
			return fmt.Errorf("decode policy bundle: %w", err)
		}
		if b.TenantID != id || b.Version != version {
			return fmt.Errorf("policy bundle is for tenant %s version %d, expected %s version %d", b.TenantID, b.Version, id, version)
		}
		if err := q.InsertPolicyVersion(ctx, sqlcgen.InsertPolicyVersionParams{
			TenantID: id, Version: version, PolicySha256: b.PolicySHA256,
			Payload: signed.Payload, Signature: signed.Signature, Kid: kid, CreatedBy: optional(p.By), Restores: optional(p.Restores),
		}); err != nil {
			return fmt.Errorf("save policy version: %w", err)
		}
		if err := q.SetActiveVersion(ctx, sqlcgen.SetActiveVersionParams{TenantID: id, ActiveVersion: version}); err != nil {
			return fmt.Errorf("activate policy version: %w", err)
		}
		_, err = queue(ctx, q, id, engine.TopicPolicy, signed)
		return err
	})
	if err != nil {
		return 0, err
	}
	return version, nil
}

// AppendAudit adds an event to the tenant's audit chain. An event that is already there
// is skipped, because the audit stream can deliver one twice. The event's reservation and
// approval are saved in the same transaction.
//
// shortcut: one transaction per event, revisit when one tenant's audit stream lags.
func (s *Store) AppendAudit(ctx context.Context, key ed25519.PrivateKey, kid string, e contracts.AuditEvent) error {
	if !e.DecidedBy.IsZero() {
		return errors.New("a runtime cannot say what a person has decided")
	}
	e.Connector, e.Tool, e.HumanSub = audit.Storable(e.Connector), audit.Storable(e.Tool), audit.Storable(e.HumanSub)
	return s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		head, err := lockChain(ctx, id, q)
		if err != nil {
			return err
		}
		if added, err := extendChain(ctx, q, head, key, kid, e); err != nil || !added {
			return err
		}
		if e.Reservation != nil {
			if err := upsertReservation(ctx, q, e); err != nil {
				return fmt.Errorf("save reservation: %w", err)
			}
		}
		if e.Approval != nil {
			if err := saveTicket(ctx, q, e); err != nil {
				return fmt.Errorf("save approval: %w", err)
			}
		}
		return nil
	})
}

// lockChain makes everything that adds to a tenant's audit chain wait for each other. It
// must be the first lock of a transaction, or two of them could wait for each other forever.
func lockChain(ctx context.Context, id contracts.TenantID, q *sqlcgen.Queries) (audit.Head, error) {
	head, err := q.LockAuditHead(ctx, id)
	if err != nil {
		return audit.Head{}, fmt.Errorf("lock audit chain: %w", err)
	}
	return audit.Head{Tenant: id, Seq: head.Seq, Hash: [32]byte(head.RowHash)}, nil
}

// extendChain adds an event after head, unless it is already there.
func extendChain(ctx context.Context, q *sqlcgen.Queries, head audit.Head, key ed25519.PrivateKey, kid string, e contracts.AuditEvent) (added bool, err error) {
	row, err := audit.Append(key, head, e)
	if err != nil {
		return false, err
	}
	n, err := q.InsertAuditLog(ctx, sqlcgen.InsertAuditLogParams{
		TenantID: head.Tenant, EventID: e.ID, OccurredAt: e.OccurredAt, Seq: row.Seq,
		PrevHash: row.PrevHash[:], RowHash: row.Hash[:], Payload: row.Payload, RowSig: row.Signature, Kid: kid,
	})
	if err != nil {
		return false, fmt.Errorf("save audit row: %w", err)
	}
	if n == 0 {
		return false, nil
	}
	if err := q.SetAuditHead(ctx, sqlcgen.SetAuditHeadParams{TenantID: head.Tenant, Seq: row.Seq, RowHash: row.Hash[:]}); err != nil {
		return false, fmt.Errorf("move audit chain head: %w", err)
	}
	return true, nil
}

// recordDecision adds what a person has decided about a call to the audit chain. opened is
// the event that made the call wait, and change edits a copy of it.
func recordDecision(ctx context.Context, q *sqlcgen.Queries, head audit.Head, key auth.SigningKey, opened contracts.AuditID, by contracts.UserID, change func(*contracts.AuditEvent)) (contracts.AuditEvent, error) {
	var e contracts.AuditEvent
	payload, err := q.GetAuditPayload(ctx, sqlcgen.GetAuditPayloadParams{TenantID: head.Tenant, EventID: opened})
	if err != nil {
		return e, fmt.Errorf("read audit event %s: %w", opened, err)
	}
	if err := json.Unmarshal(payload, &e); err != nil {
		return e, fmt.Errorf("decode audit event %s: %w", opened, err)
	}
	e.ID, e.DecidedBy, e.OccurredAt = contracts.NewAuditID(), by, time.Now().UTC().Truncate(time.Millisecond)
	change(&e)
	_, err = extendChain(ctx, q, head, key.Private(), key.ID, e)
	return e, err
}

func upsertReservation(ctx context.Context, q *sqlcgen.Queries, e contracts.AuditEvent) error {
	r := e.Reservation
	state, err := r.State.MarshalText()
	if err != nil {
		return err
	}
	quotas := []byte("{}")
	if len(r.Quotas) > 0 {
		if quotas, err = json.Marshal(r.Quotas); err != nil {
			return err
		}
	}
	return q.UpsertReservation(ctx, sqlcgen.UpsertReservationParams{
		TenantID: e.TenantID, ID: r.ID, AuditID: r.AuditID, AgentID: e.AgentID, Connector: e.Connector, ToolName: e.Tool,
		ArgsSha256: e.ArgsSHA256, IsWrite: r.Write, AmountCents: r.Amount, Currency: r.Currency, Quotas: quotas, State: string(state), SentAt: r.SentAt, EventID: e.ID,
	})
}

func saveTicket(ctx context.Context, q *sqlcgen.Queries, e contracts.AuditEvent) error {
	switch e.Approval.State {
	case contracts.ApprovalPending:
		if e.Reservation == nil {
			return errors.New("an approval needs a reservation")
		}
		return q.InsertTicket(ctx, sqlcgen.InsertTicketParams{
			TenantID: e.TenantID, ID: e.Approval.ID, AgentID: e.AgentID, Connector: e.Connector, ToolName: e.Tool,
			ArgsSha256: e.ArgsSHA256, RedactedArgs: e.RedactedArgs, ReservationID: e.Reservation.ID, ExpiresAt: e.Approval.ExpiresAt, EventID: e.ID,
		})
	case contracts.ApprovalConsumed, contracts.ApprovalExpired:
		status, err := e.Approval.State.MarshalText()
		if err != nil {
			return err
		}
		return q.CloseTicket(ctx, sqlcgen.CloseTicketParams{TenantID: e.TenantID, ID: e.Approval.ID, Status: string(status)})
	}
	return nil // the event only repeats a person's answer
}

// DecideApproval records a person's answer, in the audit chain too, and queues it for Redis,
// with a signed permit if they approve. Only the first answer counts. The caller must check
// that user may decide. It returns the audit event.
func (s *Store) DecideApproval(ctx context.Context, keys auth.Keys, id contracts.ApprovalID, user contracts.UserID, approve bool) (e contracts.AuditEvent, err error) {
	state, effect, deny := contracts.ApprovalDenied, contracts.EffectDeny, contracts.StatusApprovalDenied
	if approve {
		state, effect, deny = contracts.ApprovalApproved, contracts.EffectAllow, ""
	}
	status, err := state.MarshalText()
	if err != nil {
		return e, err
	}
	err = s.InTenant(ctx, func(tenantID contracts.TenantID, q *sqlcgen.Queries) error {
		head, err := lockChain(ctx, tenantID, q)
		if err != nil {
			return err
		}
		t, err := q.DecideTicket(ctx, sqlcgen.DecideTicketParams{TenantID: tenantID, ID: id, Status: string(status), DecidedBy: &user})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotPending
		}
		if err != nil {
			return fmt.Errorf("decide approval: %w", err)
		}
		d := engine.Decision{ID: id, Approved: approve}
		if approve {
			d.Permit, err = auth.SignPermit(keys.HITL, auth.Permit{
				Tenant: tenantID, Approval: id, Reservation: t.ReservationID, Agent: t.AgentID,
				Connector: t.Connector, Tool: t.ToolName, ArgsSHA256: t.ArgsSha256, ExpiresAt: t.ExpiresAt,
			})
			if err != nil {
				return err
			}
		}
		if _, err := queue(ctx, q, tenantID, engine.TopicApproval, d); err != nil {
			return err
		}
		e, err = recordDecision(ctx, q, head, keys.Audit, t.EventID, user, func(e *contracts.AuditEvent) {
			e.Decision, e.DenyStatus = effect, deny
			e.Approval = &contracts.Approval{ID: id, State: state, ExpiresAt: t.ExpiresAt}
		})
		return err
	})
	return e, err
}

// SetKillSwitch turns a target off or on and queues the change for Redis. Repeating a
// change does nothing. by is zero if nobody signed in for it.
func (s *Store) SetKillSwitch(ctx context.Context, k engine.KillSwitch, by contracts.UserID, reason string) error {
	if _, err := k.Target.Key(); err != nil {
		return err
	}
	if !k.On && k.Target.Permanent() {
		return ErrPermanent
	}
	agent := optional(k.Target.Agent)
	var token *string
	if !k.Target.Token.IsZero() {
		token = new(k.Target.Token.String())
	}
	return s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		// Changes of one tenant wait for each other, so that a later one always gets a
		// higher outbox ID, which Redis and the runtimes order them by.
		if _, err := q.LockPolicyState(ctx, id); err != nil {
			return fmt.Errorf("lock policy state: %w", err)
		}
		revoked, err := q.IsRevoked(ctx, sqlcgen.IsRevokedParams{TenantID: id, Scope: k.Target.Scope, AgentID: agent, TokenID: token})
		if err != nil {
			return fmt.Errorf("read kill-switch: %w", err)
		}
		if revoked == k.On {
			return nil
		}
		version, err := queue(ctx, q, id, engine.TopicKillSwitch, k)
		if err != nil {
			return err
		}
		if k.On {
			err = q.InsertRevocation(ctx, sqlcgen.InsertRevocationParams{TenantID: id, Scope: k.Target.Scope, AgentID: agent, TokenID: token, Reason: reason, Version: version, CreatedBy: optional(by)})
		} else {
			err = q.LiftRevocation(ctx, sqlcgen.LiftRevocationParams{TenantID: id, Scope: k.Target.Scope, AgentID: agent, Version: version, LiftedBy: optional(by)})
		}
		if err != nil {
			return fmt.Errorf("save kill-switch: %w", err)
		}
		return nil
	})
}

// optional returns nil for a zero value, which Postgres stores as NULL.
func optional[T comparable](v T) *T {
	if v == *new(T) {
		return nil
	}
	return &v
}

// queue returns the event's ID, which orders the changes of a tenant.
func queue(ctx context.Context, q *sqlcgen.Queries, id contracts.TenantID, topic string, change any) (int64, error) {
	payload, err := json.Marshal(change)
	if err != nil {
		return 0, err
	}
	event, err := q.InsertOutboxEvent(ctx, sqlcgen.InsertOutboxEventParams{TenantID: id, Topic: topic, Payload: payload})
	if err != nil {
		return 0, fmt.Errorf("queue %s change: %w", topic, err)
	}
	return event, nil
}

// ReconcileReservation ends a call in doubt, once user has found out whether it happened. It
// adds that to the audit chain and queues the change for Redis. Of several attempts only the
// first succeeds. It returns the audit event.
func (s *Store) ReconcileReservation(ctx context.Context, keys auth.Keys, id contracts.ReservationID, user contracts.UserID, happened bool) (e contracts.AuditEvent, err error) {
	r := engine.Reconciliation{ID: id, State: contracts.StateReleased}
	if happened {
		r.State = contracts.StateCommitted
	}
	state, err := r.State.MarshalText()
	if err != nil {
		return e, err
	}
	err = s.InTenant(ctx, func(tenantID contracts.TenantID, q *sqlcgen.Queries) error {
		head, err := lockChain(ctx, tenantID, q)
		if err != nil {
			return err
		}
		row, err := q.ReconcileReservation(ctx, sqlcgen.ReconcileReservationParams{TenantID: tenantID, ID: id, State: string(state)})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotInDoubt
		}
		if err != nil {
			return fmt.Errorf("reconcile reservation: %w", err)
		}
		if _, err := queue(ctx, q, tenantID, engine.TopicReservation, r); err != nil {
			return err
		}
		e, err = recordDecision(ctx, q, head, keys.Audit, row.EventID, user, func(e *contracts.AuditEvent) {
			e.Reservation.State, e.Reservation.SentAt = r.State, row.SentAt
			if e.Approval != nil { // it must have been given, or the call would not have been sent
				e.Approval.State, e.DenyStatus = contracts.ApprovalConsumed, ""
			}
		})
		return err
	})
	return e, err
}

// AuditHead returns the last row of the tenant's chain, and how many rows there are. In an
// intact log, that is the sequence number of the last one.
func (s *Store) AuditHead(ctx context.Context) (head audit.Head, rows int64, err error) {
	err = s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		row, err := q.GetAuditHead(ctx, id)
		if err != nil {
			return fmt.Errorf("read audit chain head: %w", err)
		}
		head, rows = audit.Head{Tenant: id, Seq: row.Seq, Hash: [32]byte(row.RowHash)}, row.Logged
		return nil
	})
	return head, rows, err
}

// AuditRows returns up to limit rows of the tenant's chain after a sequence number, in
// order, ready for audit.Verify.
func (s *Store) AuditRows(ctx context.Context, afterSeq int64, limit int32) ([]audit.Row, error) {
	var rows []audit.Row
	err := s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		logs, err := q.ListAuditLogs(ctx, sqlcgen.ListAuditLogsParams{TenantID: id, AfterSeq: afterSeq, MaxRows: limit})
		for _, l := range logs {
			rows = append(rows, audit.Row{
				Seq: l.Seq, PrevHash: [32]byte(l.PrevHash), Hash: [32]byte(l.RowHash), Payload: l.Payload, Signature: l.RowSig,
			})
		}
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("read audit rows: %w", err)
	}
	return rows, nil
}
