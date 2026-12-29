package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/authreins/ztg/internal/engine"
	"github.com/authreins/ztg/internal/store/postgres/sqlcgen"
	"github.com/authreins/ztg/pkg/contracts"
)

// What ztg-control reads to keep Redis complete, and to restore it after a loss of data.

// Tenants lists the tenants that have ever published something. The others have nothing in
// Redis.
func (r *Relay) Tenants(ctx context.Context) ([]contracts.TenantID, error) {
	ids, err := sqlcgen.New(r.pool).ListTenants(ctx)
	if err != nil {
		return nil, fmt.Errorf("list tenants: %w", err)
	}
	return ids, nil
}

// ActivePolicy returns the policy as it was published, so its lease may be over.
func (s *Store) ActivePolicy(ctx context.Context) (contracts.SignedBundle, error) {
	var b contracts.SignedBundle
	err := s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		row, err := q.GetActivePolicy(ctx, id)
		b = contracts.SignedBundle{Payload: row.Payload, Signature: row.Signature}
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return b, ErrNoPolicy
	}
	if err != nil {
		return b, fmt.Errorf("read the active policy: %w", err)
	}
	return b, nil
}

// Switches returns the last change of every kill-switch, oldest first.
func (s *Store) Switches(ctx context.Context) ([]engine.SwitchChange, error) {
	var out []engine.SwitchChange
	err := s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		rows, err := q.ListSwitches(ctx, id)
		for _, r := range rows {
			c := engine.SwitchChange{KillSwitch: engine.KillSwitch{Target: engine.Target{Scope: r.Scope}, On: r.IsOn}, Version: r.Version}
			if r.AgentID != nil {
				c.Target.Agent = *r.AgentID
			}
			if r.TokenID != nil {
				if c.Target.Token, err = contracts.ParseTokenID(*r.TokenID); err != nil {
					return err
				}
			}
			out = append(out, c)
		}
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("read kill-switches: %w", err)
	}
	return out, nil
}

// OpenReservation is a call that Postgres has not seen the end of.
type OpenReservation struct {
	ID      contracts.ReservationID
	Created time.Time
	Sent    bool
}

// OpenReservations returns the open calls that nothing was heard of since before.
func (s *Store) OpenReservations(ctx context.Context, before time.Time) ([]OpenReservation, error) {
	var out []OpenReservation
	err := s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		rows, err := q.ListOpenReservations(ctx, sqlcgen.ListOpenReservationsParams{TenantID: id, Before: before})
		for _, r := range rows {
			out = append(out, OpenReservation{ID: r.ID, Created: r.CreatedAt, Sent: r.Sent})
		}
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("read open reservations: %w", err)
	}
	return out, nil
}

// SettleReservation records what became of an open call according to Redis, and closes its
// approval. It changes nothing if an audit event has told already.
func (s *Store) SettleReservation(ctx context.Context, id contracts.ReservationID, state contracts.ReservationState) error {
	if state == contracts.StateReserved {
		return errors.New("a reservation cannot be settled as reserved")
	}
	text, err := state.MarshalText()
	if err != nil {
		return err
	}
	return s.InTenant(ctx, func(tenantID contracts.TenantID, q *sqlcgen.Queries) error {
		if err := q.SettleReservation(ctx, sqlcgen.SettleReservationParams{TenantID: tenantID, ID: id, State: string(text)}); err != nil {
			return fmt.Errorf("settle reservation: %w", err)
		}
		return nil
	})
}

// PastCalls returns the calls that still count against a quota or block an identical call.
//
// shortcut: all of them are in memory at once, revisit when one tenant has millions.
func (s *Store) PastCalls(ctx context.Context) ([]engine.PastCall, error) {
	var out []engine.PastCall
	err := s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		rows, err := q.ListPastCalls(ctx, id)
		if err != nil {
			return err
		}
		for _, r := range rows {
			c := engine.PastCall{
				ID: r.ID, AuditID: r.AuditID, Agent: r.AgentID, Connector: r.Connector, Tool: r.ToolName, ArgsSHA256: r.ArgsSha256,
				Write: r.IsWrite, Amount: r.AmountCents, SentAt: *r.SentAt,
			}
			if err := c.State.UnmarshalText([]byte(r.State)); err != nil {
				return err
			}
			if err := json.Unmarshal(r.Quotas, &c.Quotas); err != nil {
				return err
			}
			out = append(out, c)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("read past calls: %w", err)
	}
	return out, nil
}

// Caller is an agent, and the person it acted for, if any.
type Caller struct {
	Agent contracts.AgentID
	Human string
}

// RecentCallers returns who has made a call since a time.
func (s *Store) RecentCallers(ctx context.Context, since time.Time) ([]Caller, error) {
	var out []Caller
	err := s.InTenant(ctx, func(id contracts.TenantID, q *sqlcgen.Queries) error {
		rows, err := q.ListRecentCallers(ctx, sqlcgen.ListRecentCallersParams{TenantID: id, Since: since})
		if err != nil {
			return err
		}
		for _, r := range rows {
			c := Caller{Human: r.HumanSub}
			if err := c.Agent.UnmarshalText([]byte(r.AgentID)); err != nil {
				return err
			}
			out = append(out, c)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("read recent callers: %w", err)
	}
	return out, nil
}
