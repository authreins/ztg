package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/authreins/ztg/internal/engine"
	"github.com/authreins/ztg/internal/store/postgres/sqlcgen"
)

// Relay moves outbox events of every tenant to the bus, as the ztg_outbox_relay role.
type Relay struct{ pool *pgxpool.Pool }

// OpenRelay connects as ztg_outbox_relay.
func OpenRelay(ctx context.Context, url string) (*Relay, error) {
	pool, err := connect(ctx, url)
	if err != nil {
		return nil, err
	}
	return &Relay{pool}, nil
}

func (r *Relay) Close() { r.pool.Close() }

// Publish sends all waiting events, oldest first and up to limit in one transaction, and
// returns how many were sent. Events that another relay holds are skipped. An event whose
// send fails stays in the outbox and does not hold back the others, except that the rest
// waits too while Redis is unavailable. An event is sent again if the relay stops before it
// is marked, so send must be safe to repeat.
func (r *Relay) Publish(ctx context.Context, limit int32, send func(context.Context, engine.OutboxEvent) error) (int, error) {
	var last int64
	var total int
	var failed error
	for {
		var sent []int64
		var more bool
		err := pgx.BeginFunc(ctx, r.pool, func(tx pgx.Tx) error {
			q := sqlcgen.New(tx)
			events, err := q.LockUnpublishedEvents(ctx, sqlcgen.LockUnpublishedEventsParams{AfterID: last, MaxRows: limit})
			if err != nil {
				return fmt.Errorf("read outbox: %w", err)
			}
			more = len(events) > 0
			for _, e := range events {
				last = e.ID
				if err := send(ctx, engine.OutboxEvent(e)); err != nil {
					failed = errors.Join(failed, fmt.Errorf("publish outbox event %d: %w", e.ID, err))
					if errors.Is(err, engine.ErrCoordUnavailable) {
						more = false
						break
					}
					continue
				}
				sent = append(sent, e.ID)
			}
			if err := q.MarkPublished(ctx, sent); err != nil {
				return fmt.Errorf("mark outbox events published: %w", err)
			}
			return nil
		})
		if err != nil {
			return total, errors.Join(err, failed)
		}
		total += len(sent)
		if !more {
			return total, failed
		}
	}
}
