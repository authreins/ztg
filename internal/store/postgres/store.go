package postgres

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/authreins/ztg/internal/audit"
	"github.com/authreins/ztg/internal/store/postgres/sqlcgen"
	"github.com/authreins/ztg/internal/tenant"
	"github.com/authreins/ztg/pkg/contracts"
)

var (
	ErrSlugTaken      = errors.New("tenant slug is already taken")
	ErrTenantNotFound = errors.New("tenant not found")
	ErrPackExists     = errors.New("a policy pack with this name already exists")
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
	pool, err := pgxpool.New(ctx, url)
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

// PublishPolicy makes the next policy version active and queues it for the runtimes, in
// one transaction. build gets the new version number and returns the signed bundle and
// the ID of the key that signed it. Publishes of one tenant wait for each other.
func (s *Store) PublishPolicy(ctx context.Context, build func(q *sqlcgen.Queries, version int64) (contracts.SignedBundle, string, error)) (int64, error) {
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
		event, err := json.Marshal(signed)
		if err != nil {
			return fmt.Errorf("encode signed bundle: %w", err)
		}
		if err := q.InsertPolicyVersion(ctx, sqlcgen.InsertPolicyVersionParams{
			TenantID: id, Version: version, PolicySha256: b.PolicySHA256,
			Payload: signed.Payload, Signature: signed.Signature, Kid: kid,
		}); err != nil {
			return fmt.Errorf("save policy version: %w", err)
		}
		if err := q.SetActiveVersion(ctx, sqlcgen.SetActiveVersionParams{TenantID: id, ActiveVersion: version}); err != nil {
			return fmt.Errorf("activate policy version: %w", err)
		}
		if err := q.InsertOutboxEvent(ctx, sqlcgen.InsertOutboxEventParams{TenantID: id, Topic: TopicPolicy, Payload: event}); err != nil {
			return fmt.Errorf("queue policy version: %w", err)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return version, nil
}

// AppendAudit adds an event to the tenant's audit chain. An event that is already there
// is skipped, because the audit stream can deliver one twice.
//
// shortcut: one transaction per event, revisit when one tenant's audit stream lags.
func (s *Store) AppendAudit(ctx context.Context, key ed25519.PrivateKey, kid string, e contracts.AuditEvent) error {
	return s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		head, err := q.LockAuditHead(ctx, id)
		if err != nil {
			return fmt.Errorf("lock audit chain: %w", err)
		}
		row, err := audit.Append(key, audit.Head{Tenant: id, Seq: head.Seq, Hash: [32]byte(head.RowHash)}, e)
		if err != nil {
			return err
		}
		added, err := q.InsertAuditLog(ctx, sqlcgen.InsertAuditLogParams{
			TenantID: id, EventID: e.ID, OccurredAt: e.OccurredAt, Seq: row.Seq,
			PrevHash: row.PrevHash[:], RowHash: row.Hash[:], Payload: row.Payload, RowSig: row.Signature, Kid: kid,
		})
		if err != nil {
			return fmt.Errorf("save audit row: %w", err)
		}
		if added == 0 {
			return nil
		}
		if err := q.SetAuditHead(ctx, sqlcgen.SetAuditHeadParams{TenantID: id, Seq: row.Seq, RowHash: row.Hash[:]}); err != nil {
			return fmt.Errorf("move audit chain head: %w", err)
		}
		return nil
	})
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
