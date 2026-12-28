package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/authreins/ztg/internal/store/postgres/sqlcgen"
	"github.com/authreins/ztg/pkg/contracts"
)

// The topics of outbox events.
const (
	TopicPolicy     = "policy"
	TopicKillSwitch = "killswitch"
	// TopicReservation carries a Reconciliation.
	TopicReservation = "reservation"
)

// Event is one change that the runtimes must hear about.
type Event struct {
	ID       int64
	TenantID contracts.TenantID
	Topic    string
	Payload  []byte
}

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

// Publish sends up to limit waiting events, oldest first, and returns how many were
// sent. Events that another relay holds are skipped. An event whose send fails stays in
// the outbox and does not hold back the others. An event is sent again if the relay
// stops before it is marked, so send must be safe to repeat.
func (r *Relay) Publish(ctx context.Context, limit int32, send func(context.Context, Event) error) (int, error) {
	var sent []int64
	var failed error
	err := pgx.BeginFunc(ctx, r.pool, func(tx pgx.Tx) error {
		q := sqlcgen.New(tx)
		events, err := q.LockUnpublishedEvents(ctx, limit)
		if err != nil {
			return fmt.Errorf("read outbox: %w", err)
		}
		for _, e := range events {
			if err := send(ctx, Event(e)); err != nil {
				failed = errors.Join(failed, fmt.Errorf("publish outbox event %d: %w", e.ID, err))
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
		return 0, errors.Join(err, failed)
	}
	return len(sent), failed
}
