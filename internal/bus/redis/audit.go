package redis

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	goredis "github.com/redis/go-redis/v9"

	"github.com/authreins/ztg/pkg/contracts"
)

const (
	auditGroup = "ztg-control"
	// auditRetry is how long an event stays with a ztg-control replica that stopped, or
	// that failed to save it, before another one takes it over.
	auditRetry = time.Minute
	auditBatch = 100
)

// AppendAudit queues an event for the audit log. Its arguments must already be redacted.
//
// shortcut: the queue has no limit, because dropping events would lose evidence. Revisit if
// ztg-control may be down for long.
func (b *Bus) AppendAudit(ctx context.Context, e contracts.AuditEvent) error {
	data, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("encode audit event: %w", err) // such as a missing tenant
	}
	if err := b.rdb.XAdd(ctx, &goredis.XAddArgs{Stream: auditStream, Values: []string{tidField, e.TenantID.String(), "event", string(data)}}).Err(); err != nil {
		return unavailable(err)
	}
	return nil
}

// ConsumeAudit passes waiting events to save and removes those it saved, which it counts.
// Replicas share the work, each under its own name. An event can come twice, so save must
// skip one that it knows. An event that fails stays in the queue and comes back later.
func (b *Bus) ConsumeAudit(ctx context.Context, replica string, block time.Duration, save func(context.Context, contracts.AuditEvent) error) (int, error) {
	// Redis may have lost the group with its data.
	err := b.rdb.XGroupCreateMkStream(ctx, auditStream, auditGroup, "0").Err()
	if err != nil && !goredis.HasErrorPrefix(err, "BUSYGROUP") {
		return 0, unavailable(err)
	}
	messages, _, err := b.rdb.XAutoClaim(ctx, &goredis.XAutoClaimArgs{
		Stream: auditStream, Group: auditGroup, Consumer: replica, MinIdle: b.auditRetry, Start: "0", Count: auditBatch,
	}).Result()
	if err != nil {
		return 0, unavailable(err)
	}
	if len(messages) == 0 {
		streams, err := b.rdb.XReadGroup(ctx, &goredis.XReadGroupArgs{
			Group: auditGroup, Consumer: replica, Streams: []string{auditStream, ">"}, Count: auditBatch, Block: block,
		}).Result()
		if err != nil && !errors.Is(err, goredis.Nil) {
			return 0, unavailable(err)
		}
		for _, s := range streams {
			messages = append(messages, s.Messages...)
		}
	}
	saved := 0
	var failed error
	for _, m := range messages {
		if err := b.saveAudit(ctx, m, save); err != nil {
			failed = errors.Join(failed, fmt.Errorf("audit entry %s: %w", m.ID, err))
			continue
		}
		saved++
	}
	return saved, failed
}

func (b *Bus) saveAudit(ctx context.Context, m goredis.XMessage, save func(context.Context, contracts.AuditEvent) error) error {
	tenant, err := entryTenant(m)
	if err != nil {
		return err
	}
	var e contracts.AuditEvent
	if err := decodeStrict([]byte(field(m, "event")), &e); err != nil {
		return err
	}
	if e.TenantID != tenant {
		return errors.New("the event belongs to another tenant than its entry")
	}
	if err := save(ctx, e); err != nil {
		return err
	}
	_, err = b.rdb.TxPipelined(ctx, func(p goredis.Pipeliner) error {
		p.XAck(ctx, auditStream, auditGroup, m.ID)
		p.XDel(ctx, auditStream, m.ID)
		return nil
	})
	if err != nil {
		return unavailable(err)
	}
	return nil
}
