package control

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/authreins/ztg/internal/engine"
	"github.com/authreins/ztg/internal/policy"
	"github.com/authreins/ztg/internal/store/postgres"
	"github.com/authreins/ztg/internal/tenant"
	"github.com/authreins/ztg/pkg/contracts"
)

const (
	maintainPause = 5 * time.Second
	// maintainTime limits one round. A restore may take long, but it can be cut off anywhere.
	maintainTime = 10 * time.Minute
	// policyLease is how long the runtimes may use a policy without hearing from ztg-control.
	policyLease = time.Hour
	// openPause gives the audit event about the end of a call time to arrive.
	openPause = time.Minute
	// forgotten is a bit longer than Redis keeps a call that is not settled.
	forgotten = 25 * time.Hour
	// taintTime is as long as a taint lasts.
	taintTime = 30 * time.Minute
)

// maintain keeps the data of every tenant in Redis complete and current.
//
// shortcut: every replica visits all tenants one after the other, revisit when a round takes
// longer than the pause.
func (a *App) maintain(ctx context.Context) error {
	ids, err := a.relay.Tenants(ctx)
	if err != nil {
		return err
	}
	var failed error
	for _, id := range ids {
		if err := a.maintainTenant(tenant.NewContext(ctx, id), id); err != nil {
			failed = errors.Join(failed, fmt.Errorf("tenant %s: %w", id, err))
			if errors.Is(err, engine.ErrCoordUnavailable) {
				break
			}
		}
	}
	return failed
}

func (a *App) maintainTenant(ctx context.Context, id contracts.TenantID) error {
	ready, err := a.bus.Ready(ctx, id)
	if err != nil {
		return err
	}
	if !ready {
		if err := a.bus.Restore(ctx, id, func(ctx context.Context) ([]engine.PastCall, error) { return a.restore(ctx, id) }); err != nil {
			return fmt.Errorf("restore: %w", err)
		}
		a.log.InfoContext(ctx, "restored the tenant's data in Redis", "tenant", id.String())
	}
	_, sweepErr := a.bus.Sweep(ctx, id)
	return errors.Join(a.renewPolicy(ctx, id), sweepErr, a.settleOpen(ctx, id, false))
}

// restore brings back everything but the past calls, which it returns.
func (a *App) restore(ctx context.Context, id contracts.TenantID) ([]engine.PastCall, error) {
	if err := a.settleOpen(ctx, id, true); err != nil {
		return nil, err
	}
	switches, err := a.store.Switches(ctx)
	if err != nil {
		return nil, err
	}
	for _, s := range switches {
		if _, err := a.bus.SetKillSwitch(ctx, id, s.KillSwitch, s.Version); err != nil {
			return nil, err
		}
	}
	// Postgres does not know who was tainted, so everyone who was active may be. The policy
	// decides whether the person counts, so both the agent and the person are marked.
	callers, err := a.store.RecentCallers(ctx, time.Now().Add(-taintTime))
	if err != nil {
		return nil, err
	}
	for _, c := range callers {
		for _, human := range []string{"", c.Human} {
			if err := a.bus.Taint(ctx, id, c.Agent, human); err != nil {
				return nil, err
			}
		}
	}
	return a.store.PastCalls(ctx)
}

// renewPolicy publishes the active policy again, with a fresh lease, if Redis has lost it or
// less than half of its lease is left.
func (a *App) renewPolicy(ctx context.Context, id contracts.TenantID) error {
	saved, err := a.store.ActivePolicy(ctx)
	if errors.Is(err, postgres.ErrNoPolicy) {
		return nil
	}
	if err != nil {
		return err
	}
	key := a.keys.Policy.Public().Key()
	active, err := policy.Open(key, saved)
	if err != nil {
		return fmt.Errorf("the active policy cannot be renewed, publish it again: %w", err)
	}
	if active.TenantSlug == "" {
		return policy.ErrOldBundle // the runtimes refuse it
	}
	current, err := a.bus.LatestBundle(ctx, id)
	if errors.Is(err, engine.ErrCoordUnavailable) {
		return err
	}
	if err == nil {
		b, err := policy.Open(key, current)
		if err == nil && b.Version >= active.Version && time.Until(b.LeaseExpiresAt) > policyLease/2 {
			return nil
		}
	}
	active.IssuedAt = time.Now().UTC()
	active.LeaseExpiresAt = active.IssuedAt.Add(policyLease)
	renewed, err := policy.Sign(a.keys.Policy.Private(), active)
	if err != nil {
		return err
	}
	return a.bus.PublishBundle(ctx, key, id, renewed)
}

// settleOpen asks Redis about calls that Postgres has not seen the end of, because a runtime
// or ztg-control stopped at the wrong time. If Redis does not know one either, it was
// released if it was not sent, and is in doubt if it was. lost says that Redis has lost its
// data, so there is no need to wait.
func (a *App) settleOpen(ctx context.Context, id contracts.TenantID, lost bool) error {
	before := time.Now().Add(-openPause)
	if lost {
		before = time.Now().Add(time.Hour) // all of them, even if the database's clock is ahead
	}
	open, err := a.store.OpenReservations(ctx, before)
	if err != nil {
		return err
	}
	ids := make([]contracts.ReservationID, len(open))
	for i, r := range open {
		ids[i] = r.ID
	}
	states, err := a.bus.States(ctx, id, ids)
	if err != nil {
		return err
	}
	for _, r := range open {
		state, known := states[r.ID]
		switch {
		case known && state == contracts.StateReserved, !known && !lost && time.Since(r.Created) < forgotten:
			continue
		case !known && r.Sent:
			state = contracts.StateInDoubt
		case !known:
			state = contracts.StateReleased
		}
		if err := a.store.SettleReservation(ctx, r.ID, state); err != nil {
			return err
		}
	}
	return nil
}
