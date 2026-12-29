package control

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/authreins/ztg/internal/engine"
	"github.com/authreins/ztg/internal/tenant"
	"github.com/authreins/ztg/pkg/contracts"
)

const (
	// relayPause is how long a kill-switch or an approval may wait before it goes to Redis.
	relayPause = 200 * time.Millisecond
	relayBatch = 100
	auditPause = time.Second // after a failure
	auditBlock = time.Second
	// roundTime limits one round of a worker, and so how long a shutdown waits for it.
	roundTime = 10 * time.Second
	// logPause keeps an outage from filling the log.
	logPause = 10 * time.Second
)

// startWorkers runs the background jobs until ctx ends. The returned function waits for the
// rounds in progress. Every replica runs all workers, because each job can be shared.
func (a *App) startWorkers(ctx context.Context) (wait func()) {
	var wg sync.WaitGroup
	wg.Go(func() { a.work(ctx, "relay", relayPause, a.relayChanges) })
	wg.Go(func() { a.work(ctx, "audit", auditPause, a.saveAudit) })
	wg.Go(func() {
		a.work(ctx, "maintain", cmp.Or(a.cfg.maintainPause, maintainPause), func(context.Context) (bool, error) {
			// Unlike the other rounds, this one may be cut off when ztg-control stops.
			roundCtx, cancel := context.WithTimeout(ctx, maintainTime)
			defer cancel()
			err := a.maintain(roundCtx)
			if ctx.Err() != nil {
				return false, nil
			}
			return false, err
		})
	})
	return wg.Wait
}

// work repeats round until ctx ends, with a pause unless round asks to go on. A round that
// has begun may finish.
func (a *App) work(ctx context.Context, name string, pause time.Duration, round func(context.Context) (again bool, err error)) {
	var logged time.Time
	for ctx.Err() == nil {
		roundCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), roundTime)
		again, err := round(roundCtx)
		cancel()
		if err != nil && time.Since(logged) >= logPause {
			a.log.ErrorContext(ctx, "background work failed and is tried again", "worker", name, "error", err)
			logged = time.Now()
		}
		if again {
			continue
		}
		select {
		case <-ctx.Done():
		case <-time.After(pause):
		}
	}
}

// relayChanges brings what the console changed in Postgres to Redis.
func (a *App) relayChanges(ctx context.Context) (bool, error) {
	_, err := a.relay.Publish(ctx, relayBatch, func(ctx context.Context, e engine.OutboxEvent) error {
		released, err := a.bus.Deliver(ctx, a.keys.Policy.Public().Key(), e)
		for _, r := range released {
			// If this fails, or runs before the event that opened the reservation, then
			// settleOpen corrects it later.
			err = errors.Join(err, a.store.SettleReservation(tenant.NewContext(ctx, e.TenantID), r.ID, r.State))
		}
		return err
	})
	return false, err
}

// saveAudit moves waiting events from Redis to the audit log, and gives the sink a copy.
func (a *App) saveAudit(ctx context.Context) (bool, error) {
	var saved []contracts.AuditEvent
	_, err := a.bus.ConsumeAudit(ctx, a.replica, auditBlock, func(ctx context.Context, e contracts.AuditEvent) error {
		if err := a.store.AppendAudit(tenant.NewContext(ctx, e.TenantID), a.keys.Audit.Private(), a.keys.Audit.ID, e); err != nil {
			return err
		}
		if err := a.confirm(ctx, e); err != nil {
			return err
		}
		saved = append(saved, e)
		return nil
	})
	again := err == nil // a sink that fails must not slow the audit log down
	if len(saved) > 0 {
		if sinkErr := a.sink.Export(ctx, saved); sinkErr != nil {
			err = errors.Join(err, fmt.Errorf("export %d audit events: %w", len(saved), sinkErr))
		}
	}
	return again, err
}

// confirm tells Redis that a call has succeeded, in case the runtime could not. Otherwise the
// call would block an identical one, although Postgres knows better.
func (a *App) confirm(ctx context.Context, e contracts.AuditEvent) error {
	if e.Reservation == nil || e.Reservation.State != contracts.StateCommitted {
		return nil
	}
	_, err := a.bus.Settle(ctx, e.TenantID, e.Reservation.ID, contracts.StateCommitted)
	if errors.Is(err, engine.ErrNotReserved) {
		return nil // settled long ago
	}
	return err
}
