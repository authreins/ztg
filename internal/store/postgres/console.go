package postgres

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/authreins/ztg/internal/engine"
	"github.com/authreins/ztg/internal/policy"
	"github.com/authreins/ztg/internal/store/postgres/sqlcgen"
	"github.com/authreins/ztg/pkg/contracts"
)

var (
	ErrNotFound    = errors.New("not found")
	ErrAgentExists = errors.New("an agent with this slug already exists")
	ErrPackInUse   = errors.New("an agent still uses this policy pack")
	// ErrUnknownPack means an agent names a pack that the tenant does not have.
	ErrUnknownPack = errors.New("unknown policy pack")
	// ErrBadDraft means that a saved document cannot be read anymore.
	ErrBadDraft = errors.New("the draft is not valid")
)

// Agent is the draft of one agent. Everything but Stopped takes effect when a policy is
// published.
type Agent struct {
	ID         contracts.AgentID    `json:"id"`
	Slug       string               `json:"slug"`
	Name       string               `json:"name"`
	CallerMode contracts.CallerMode `json:"caller_mode"`
	Mode       contracts.Mode       `json:"mode"`
	// MaxTokenTTL is in seconds.
	MaxTokenTTL int32    `json:"max_token_ttl_seconds"`
	Packs       []string `json:"packs"`
	// Overrides is YAML, or empty.
	Overrides string `json:"overrides_yaml"`
	// Stopped is true while the agent's own kill-switch is on.
	Stopped   bool      `json:"stopped"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Agents returns every agent, by slug.
func (s *Store) Agents(ctx context.Context) (agents []Agent, err error) {
	err = s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		agents, err = listAgents(ctx, id, q, "")
		return err
	})
	return agents, err
}

// Agent returns one agent, or ErrNotFound.
func (s *Store) Agent(ctx context.Context, slug string) (Agent, error) {
	if slug == "" {
		return Agent{}, ErrNotFound
	}
	var found []Agent
	err := s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) (err error) {
		found, err = listAgents(ctx, id, q, slug)
		return err
	})
	if err == nil && len(found) == 0 {
		err = ErrNotFound
	}
	if err != nil {
		return Agent{}, err
	}
	return found[0], nil
}

func listAgents(ctx context.Context, id contracts.TenantID, q *sqlcgen.Queries, slug string) ([]Agent, error) {
	rows, err := q.ListAgents(ctx, sqlcgen.ListAgentsParams{TenantID: id, Slug: slug})
	if err != nil {
		return nil, fmt.Errorf("read agents: %w", err)
	}
	agents := make([]Agent, len(rows))
	for i, r := range rows {
		agents[i] = Agent{
			ID: r.ID, Slug: r.Slug, Name: r.Name, MaxTokenTTL: r.MaxTokenTtl, Packs: r.Packs, Overrides: value(r.OverridesYaml),
			Stopped: r.Stopped, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
		}
		if err := errors.Join(agents[i].CallerMode.UnmarshalText([]byte(r.CallerMode)), agents[i].Mode.UnmarshalText([]byte(r.Mode))); err != nil {
			return nil, err
		}
	}
	return agents, nil
}

// CreateAgent adds an agent, ignoring its ID and times.
func (s *Store) CreateAgent(ctx context.Context, a Agent) error {
	caller, mode, err := agentModes(a)
	if err != nil {
		return err
	}
	a.ID = contracts.NewAgentID()
	err = s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		if err := q.InsertAgent(ctx, sqlcgen.InsertAgentParams{
			TenantID: id, ID: a.ID, Slug: a.Slug, Name: a.Name, CallerMode: caller, Mode: mode, MaxTokenTtl: a.MaxTokenTTL, OverridesYaml: optional(a.Overrides),
		}); err != nil {
			return err
		}
		return attachPacks(ctx, id, q, a)
	})
	if violates(err, "agents_tenant_id_slug_key") {
		return ErrAgentExists
	}
	return err
}

// UpdateAgent changes the agent with a.Slug, or returns ErrNotFound.
//
// shortcut: the last of two people who edit the same draft wins, revisit when several admins
// work at once. Publishing always shows the result first.
func (s *Store) UpdateAgent(ctx context.Context, a Agent) error {
	caller, mode, err := agentModes(a)
	if err != nil {
		return err
	}
	return s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		a.ID, err = q.UpdateAgent(ctx, sqlcgen.UpdateAgentParams{
			TenantID: id, Slug: a.Slug, Name: a.Name, CallerMode: caller, Mode: mode, MaxTokenTtl: a.MaxTokenTTL, OverridesYaml: optional(a.Overrides),
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("update agent: %w", err)
		}
		if err := q.DetachPacks(ctx, sqlcgen.DetachPacksParams{TenantID: id, AgentID: a.ID}); err != nil {
			return fmt.Errorf("detach packs: %w", err)
		}
		return attachPacks(ctx, id, q, a)
	})
}

func agentModes(a Agent) (caller, mode string, err error) {
	c, err := a.CallerMode.MarshalText()
	if err != nil {
		return "", "", err
	}
	m, err := a.Mode.MarshalText()
	return string(c), string(m), err
}

func attachPacks(ctx context.Context, id contracts.TenantID, q *sqlcgen.Queries, a Agent) error {
	names := map[string]bool{}
	for _, name := range a.Packs {
		names[name] = true
	}
	n, err := q.AttachPacks(ctx, sqlcgen.AttachPacksParams{TenantID: id, AgentID: a.ID, Names: a.Packs})
	if err != nil {
		return fmt.Errorf("attach packs: %w", err)
	}
	if n != int64(len(names)) {
		return ErrUnknownPack
	}
	return nil
}

// Pack is the draft of one of the tenant's policy packs.
type Pack struct {
	Name   string
	Source string
	// Template is the starter pack that it was copied from, or empty, and TemplateSHA256
	// the hash of that version.
	Template       string
	TemplateSHA256 string
	// Agents lists who uses it, by slug.
	Agents    []string
	UpdatedAt time.Time
}

// Packs returns every pack, by name.
func (s *Store) Packs(ctx context.Context) (packs []Pack, err error) {
	err = s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		packs, err = listPacks(ctx, id, q, "")
		return err
	})
	return packs, err
}

// Pack returns one pack, or ErrNotFound.
func (s *Store) Pack(ctx context.Context, name string) (Pack, error) {
	if name == "" {
		return Pack{}, ErrNotFound
	}
	var found []Pack
	err := s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) (err error) {
		found, err = listPacks(ctx, id, q, name)
		return err
	})
	if err == nil && len(found) == 0 {
		err = ErrNotFound
	}
	if err != nil {
		return Pack{}, err
	}
	return found[0], nil
}

func listPacks(ctx context.Context, id contracts.TenantID, q *sqlcgen.Queries, name string) ([]Pack, error) {
	rows, err := q.ListPacks(ctx, sqlcgen.ListPacksParams{TenantID: id, Name: name})
	if err != nil {
		return nil, fmt.Errorf("read policy packs: %w", err)
	}
	packs := make([]Pack, len(rows))
	for i, r := range rows {
		packs[i] = Pack{
			Name: r.Name, Source: r.SourceYaml, Template: value(r.Template), TemplateSHA256: value(r.TemplateSha256), Agents: r.Agents, UpdatedAt: r.UpdatedAt,
		}
	}
	return packs, nil
}

// CreatePack adds a pack that is not a copy of a starter pack. name must be the one inside
// source.
func (s *Store) CreatePack(ctx context.Context, name, source string) error {
	err := s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		return q.InsertPack(ctx, sqlcgen.InsertPackParams{TenantID: id, ID: contracts.NewPackID(), Name: name, SourceYaml: source})
	})
	if violates(err, "policy_packs_tenant_id_name_key") {
		return ErrPackExists
	}
	return err
}

// UpdatePack changes a pack, or returns ErrNotFound. templateSHA256 is set if source is now
// the same as that version of the starter pack.
func (s *Store) UpdatePack(ctx context.Context, name, source, templateSHA256 string) error {
	return s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		n, err := q.UpdatePack(ctx, sqlcgen.UpdatePackParams{TenantID: id, Name: name, SourceYaml: source, TemplateSha256: optional(templateSHA256)})
		return changed(n, err)
	})
}

// DeletePack returns ErrPackInUse while an agent uses the pack.
func (s *Store) DeletePack(ctx context.Context, name string) error {
	err := s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		n, err := q.DeletePack(ctx, sqlcgen.DeletePackParams{TenantID: id, Name: name})
		return changed(n, err)
	})
	if violates(err, "agent_pack_attachments_tenant_id_pack_id_fkey") {
		return ErrPackInUse
	}
	return err
}

// Guardrails returns the draft of the Org Guardrails as YAML, or "".
func (s *Store) Guardrails(ctx context.Context) (string, error) {
	var yaml *string
	err := s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) (err error) {
		yaml, err = q.GetGuardrails(ctx, id)
		return err
	})
	return value(yaml), err
}

func (s *Store) SetGuardrails(ctx context.Context, yaml string) error {
	return s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		return q.SetGuardrails(ctx, sqlcgen.SetGuardrailsParams{TenantID: id, GuardrailsYaml: optional(yaml)})
	})
}

// Draft returns everything that the next policy version would hold.
func (s *Store) Draft(ctx context.Context, builtin map[string][]byte) (src policy.Source, err error) {
	err = s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		src, err = ReadDraft(ctx, id, q, builtin)
		return err
	})
	return src, err
}

// ReadDraft is Draft for use inside PublishPolicy. It leaves out the version and the lease.
func ReadDraft(ctx context.Context, id contracts.TenantID, q *sqlcgen.Queries, builtin map[string][]byte) (policy.Source, error) {
	src := policy.Source{TenantID: id}
	var err error
	if src.TenantSlug, err = q.GetTenantSlug(ctx, id); err != nil {
		return src, fmt.Errorf("read the tenant's slug: %w", err)
	}
	yaml, err := q.GetGuardrails(ctx, id)
	if err != nil {
		return src, fmt.Errorf("read guardrails: %w", err)
	}
	if yaml != nil {
		if src.Guardrails, err = policy.ParseGuardrails([]byte(*yaml)); err != nil {
			return src, fmt.Errorf("%w: guardrails: %w", ErrBadDraft, err)
		}
	}
	packs, err := listPacks(ctx, id, q, "")
	if err != nil {
		return src, err
	}
	docs := map[string]*policy.Document{}
	for _, p := range packs {
		if len(p.Agents) == 0 {
			continue // it must not stop anyone from publishing
		}
		if docs[p.Name], err = policy.ParsePack([]byte(p.Source)); err != nil {
			return src, fmt.Errorf("%w: pack %s: %w", ErrBadDraft, p.Name, err)
		}
	}
	agents, err := listAgents(ctx, id, q, "")
	if err != nil {
		return src, err
	}
	for _, a := range agents {
		as := policy.AgentSource{ID: a.ID, Slug: a.Slug, CallerMode: a.CallerMode, Mode: a.Mode}
		for _, name := range a.Packs {
			if docs[name] == nil {
				return src, fmt.Errorf("%w: agent %s: pack %s was just changed", ErrBadDraft, a.Slug, name)
			}
			as.Packs = append(as.Packs, docs[name])
		}
		if a.Overrides != "" {
			if as.Overrides, err = policy.ParseOverrides([]byte(a.Overrides)); err != nil {
				return src, fmt.Errorf("%w: overrides of agent %s: %w", ErrBadDraft, a.Slug, err)
			}
		}
		src.Agents = append(src.Agents, as)
	}
	src.Connectors, err = draftConnectors(ctx, id, q, builtin)
	return src, err
}

// PolicyVersion describes one published policy.
type PolicyVersion struct {
	Version     int64     `json:"version"`
	SHA256      string    `json:"policy_sha256"`
	PublishedAt time.Time `json:"published_at"`
	// PublishedBy is an email, or empty if nobody signed in for it.
	PublishedBy string `json:"published_by"`
	// Restores is the older version that a rollback brought back.
	Restores int64 `json:"restores,omitzero"`
}

// PolicyVersions returns the newest versions, newest first. The first one is active.
func (s *Store) PolicyVersions(ctx context.Context) ([]PolicyVersion, error) {
	var out []PolicyVersion
	err := s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		rows, err := q.ListPolicyVersions(ctx, id)
		for _, r := range rows {
			out = append(out, PolicyVersion{
				Version: r.Version, SHA256: r.PolicySha256, PublishedAt: r.CreatedAt, PublishedBy: r.CreatedBy, Restores: value(r.Restores),
			})
		}
		return err
	})
	return out, err
}

// PolicyVersion returns one published policy, or ErrNotFound. The caller must verify it.
func (s *Store) PolicyVersion(ctx context.Context, version int64) (b contracts.SignedBundle, err error) {
	err = s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		b, err = ReadPolicyVersion(ctx, id, q, version)
		return err
	})
	return b, err
}

// ReadPolicyVersion is PolicyVersion for use inside PublishPolicy.
func ReadPolicyVersion(ctx context.Context, id contracts.TenantID, q *sqlcgen.Queries, version int64) (contracts.SignedBundle, error) {
	r, err := q.GetPolicyVersion(ctx, sqlcgen.GetPolicyVersionParams{TenantID: id, Version: version})
	if errors.Is(err, pgx.ErrNoRows) {
		return contracts.SignedBundle{}, ErrNotFound
	}
	return contracts.SignedBundle{Payload: r.Payload, Signature: r.Signature}, err
}

// ByCLI is the creator of a token that was made on the server, without a console user.
const ByCLI = "ztg-ctl"

// AgentToken is what is known about a token that was minted.
type AgentToken struct {
	ID      contracts.TokenID `json:"id"`
	Name    string            `json:"name"`
	Trigger contracts.Trigger `json:"trigger"`
	// HumanSub is the person behind a shared bot, or empty.
	HumanSub    string    `json:"human_sub,omitempty"`
	HumanGroups []string  `json:"human_groups,omitempty"`
	CreatedBy   string    `json:"created_by"`
	CreatedAt   time.Time `json:"created_at"`
	ExpiresAt   time.Time `json:"expires_at"`
	Revoked     bool      `json:"revoked"`
}

// AddAgentToken records a token before anyone gets it, so that it can always be revoked. by is
// zero for ztg-ctl.
func (s *Store) AddAgentToken(ctx context.Context, agent contracts.AgentID, by contracts.UserID, t AgentToken) error {
	trigger, err := t.Trigger.MarshalText()
	if err != nil {
		return err
	}
	groups := t.HumanGroups
	if groups == nil {
		groups = []string{}
	}
	return s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		return q.InsertAgentToken(ctx, sqlcgen.InsertAgentTokenParams{
			TenantID: id, ID: t.ID, AgentID: agent, Name: t.Name, Trigger: string(trigger),
			HumanSub: optional(t.HumanSub), HumanGroups: groups, CreatedBy: optional(by), ExpiresAt: t.ExpiresAt,
		})
	})
}

// AgentTokens returns an agent's tokens that have not expired, newest first.
func (s *Store) AgentTokens(ctx context.Context, agent contracts.AgentID) ([]AgentToken, error) {
	var out []AgentToken
	err := s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		rows, err := q.ListAgentTokens(ctx, sqlcgen.ListAgentTokensParams{TenantID: id, AgentID: agent})
		if err != nil {
			return err
		}
		for _, r := range rows {
			t := AgentToken{
				ID: r.ID, Name: r.Name, HumanSub: value(r.HumanSub), HumanGroups: r.HumanGroups,
				CreatedBy: cmp.Or(r.CreatedBy, ByCLI), CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt, Revoked: r.Revoked,
			}
			if err := t.Trigger.UnmarshalText([]byte(r.Trigger)); err != nil {
				return err
			}
			out = append(out, t)
		}
		return nil
	})
	return out, err
}

// HasAgentToken reports whether a token was minted for the agent.
func (s *Store) HasAgentToken(ctx context.Context, agent contracts.AgentID, token contracts.TokenID) (has bool, err error) {
	err = s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		has, err = q.HasAgentToken(ctx, sqlcgen.HasAgentTokenParams{TenantID: id, AgentID: agent, ID: token})
		return err
	})
	return has, err
}

// ActiveSwitch is a kill-switch that is on.
type ActiveSwitch struct {
	Target engine.Target
	// Agent is the slug, or empty for the whole tenant.
	Agent   string
	Reason  string
	Since   time.Time
	By      string
	Version int64
}

// ActiveSwitches returns everything that is off now, newest first.
func (s *Store) ActiveSwitches(ctx context.Context) ([]ActiveSwitch, error) {
	var out []ActiveSwitch
	err := s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		rows, err := q.ListActiveSwitches(ctx, id)
		if err != nil {
			return err
		}
		for _, r := range rows {
			t := engine.Target{Scope: r.Scope, Agent: value(r.AgentID)}
			if r.TokenID != nil {
				if t.Token, err = contracts.ParseTokenID(*r.TokenID); err != nil {
					return err
				}
			}
			out = append(out, ActiveSwitch{Target: t, Agent: r.Agent, Reason: r.Reason, Since: r.CreatedAt, By: r.CreatedBy, Version: r.Version})
		}
		return nil
	})
	return out, err
}

// Ticket is a request to a person to approve one call.
type Ticket struct {
	ID          contracts.ApprovalID
	Status      contracts.ApprovalState
	Agent       string
	RequestedAt time.Time
	ExpiresAt   time.Time
	// DecidedBy is an email. It is empty, and DecidedAt nil, if nobody has answered.
	DecidedBy string
	DecidedAt *time.Time
	// Event is what the call wanted to do.
	Event contracts.AuditEvent
}

// Tickets returns the requests that wait for an answer, those that expire first at the top,
// or the latest ones that are over.
func (s *Store) Tickets(ctx context.Context, pending bool) ([]Ticket, error) {
	return s.tickets(ctx, sqlcgen.ListTicketsParams{Pending: pending})
}

// Ticket returns one request, or ErrNotFound.
func (s *Store) Ticket(ctx context.Context, id contracts.ApprovalID) (Ticket, error) {
	found, err := s.tickets(ctx, sqlcgen.ListTicketsParams{ID: pgtype.UUID{Bytes: id.Bytes(), Valid: true}})
	if err == nil && len(found) == 0 {
		err = ErrNotFound
	}
	if err != nil {
		return Ticket{}, err
	}
	return found[0], nil
}

func (s *Store) tickets(ctx context.Context, p sqlcgen.ListTicketsParams) ([]Ticket, error) {
	var out []Ticket
	err := s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		p.TenantID = id
		rows, err := q.ListTickets(ctx, p)
		if err != nil {
			return err
		}
		for _, r := range rows {
			t := Ticket{ID: r.ID, Agent: r.Agent, RequestedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt, DecidedBy: r.DecidedBy, DecidedAt: r.DecidedAt}
			if err := errors.Join(t.Status.UnmarshalText([]byte(r.Status)), json.Unmarshal(r.Payload, &t.Event)); err != nil {
				return fmt.Errorf("approval %s: %w", r.ID, err)
			}
			out = append(out, t)
		}
		return nil
	})
	return out, err
}

// DoubtfulCall may or may not have happened.
type DoubtfulCall struct {
	ID     contracts.ReservationID
	Agent  string
	SentAt time.Time
	// Event is what the call wanted to do.
	Event contracts.AuditEvent
}

// CallsInDoubt returns the calls that a person must look into, newest first.
func (s *Store) CallsInDoubt(ctx context.Context) ([]DoubtfulCall, error) {
	var out []DoubtfulCall
	err := s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		rows, err := q.ListInDoubt(ctx, id)
		if err != nil {
			return err
		}
		for _, r := range rows {
			c := DoubtfulCall{ID: r.ID, Agent: r.Agent, SentAt: value(r.SentAt)}
			if err := json.Unmarshal(r.Payload, &c.Event); err != nil {
				return fmt.Errorf("reservation %s: %w", r.ID, err)
			}
			out = append(out, c)
		}
		return nil
	})
	return out, err
}

// AuditFilter picks audit events. Zero values do not limit anything but Limit.
type AuditFilter struct {
	// Before is the sequence number after the last event to return.
	Before int64
	// After is the sequence number before the first event to return.
	After    int64
	Agent    string
	Decision string
	Limit    int32
}

// AuditEntry is one row of the audit log, for people to read.
type AuditEntry struct {
	Seq  int64
	Hash []byte
	// Payload is the event's JSON as it was signed.
	Payload []byte
	Agent   string
	// DecidedBy is an email, or empty.
	DecidedBy string
}

// AuditEntries returns the newest events that match, newest first.
func (s *Store) AuditEntries(ctx context.Context, f AuditFilter) ([]AuditEntry, error) {
	var out []AuditEntry
	err := s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		rows, err := q.ListAuditEvents(ctx, sqlcgen.ListAuditEventsParams{TenantID: id, Before: f.Before, After: f.After, Agent: f.Agent, Decision: f.Decision, MaxRows: f.Limit})
		for _, r := range rows {
			out = append(out, AuditEntry{Seq: r.Seq, Hash: r.RowHash, Payload: r.Payload, Agent: r.Agent, DecidedBy: r.DecidedBy})
		}
		return err
	})
	return out, err
}

// value returns the zero value for NULL.
func value[T any](p *T) T {
	if p == nil {
		return *new(T)
	}
	return *p
}

func changed(rows int64, err error) error {
	if err == nil && rows == 0 {
		return ErrNotFound
	}
	return err
}

func violates(err error, constraint string) bool {
	pgErr, ok := errors.AsType[*pgconn.PgError](err)
	return ok && pgErr.ConstraintName == constraint
}
