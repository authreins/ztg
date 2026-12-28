package redis

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	goredis "github.com/redis/go-redis/v9"

	"github.com/authreins/ztg/internal/engine"
	"github.com/authreins/ztg/internal/policy"
	"github.com/authreins/ztg/pkg/contracts"
)

// These keys are shared by all tenants, so every entry must name its tenant in "tid".
// docs/ARCHITECTURE.md §5.6 lists the only global keys that may exist.
const (
	PolicyStream     = "ztg:events:policy"
	KillSwitchStream = "ztg:events:killswitch"
	auditStream      = "ztg:audit:stream"

	tidField = "tid"
	// maxEvents is roughly how many changes a stream keeps. A runtime that falls further
	// behind catches up with its regular poll.
	maxEvents = 10_000
)

// Deliver brings one outbox event to Redis. It is safe to repeat, because the outbox can
// deliver an event twice. It returns the reservations that a kill-switch released.
func (b *Bus) Deliver(ctx context.Context, policyKey ed25519.PublicKey, e engine.OutboxEvent) ([]Swept, error) {
	switch e.Topic {
	case engine.TopicPolicy:
		var s contracts.SignedBundle
		if err := decodeStrict(e.Payload, &s); err != nil {
			return nil, err
		}
		return nil, b.PublishBundle(ctx, policyKey, e.TenantID, s)
	case engine.TopicKillSwitch:
		var k engine.KillSwitch
		if err := decodeStrict(e.Payload, &k); err != nil {
			return nil, err
		}
		return b.SetKillSwitch(ctx, e.TenantID, k, e.ID)
	case engine.TopicReservation:
		var r engine.Reconciliation
		if err := decodeStrict(e.Payload, &r); err != nil {
			return nil, err
		}
		if r.State != contracts.StateCommitted && r.State != contracts.StateReleased {
			return nil, errors.New("a reconciliation must say whether the call happened")
		}
		err := b.Reconcile(ctx, e.TenantID, r.ID, r.State == contracts.StateCommitted)
		if errors.Is(err, engine.ErrNotReserved) {
			return nil, nil // delivered before, or a retry has succeeded in the meantime
		}
		return nil, err
	case engine.TopicApproval:
		var d engine.Decision
		if err := decodeStrict(e.Payload, &d); err != nil {
			return nil, err
		}
		return nil, b.Decide(ctx, e.TenantID, d)
	}
	return nil, fmt.Errorf("unknown outbox topic %q", e.Topic)
}

// PublishBundle stores a tenant's policy if it is newer, or the same with a longer lease,
// and tells the runtimes.
func (b *Bus) PublishBundle(ctx context.Context, key ed25519.PublicKey, tenant contracts.TenantID, s contracts.SignedBundle) error {
	p, err := policy.Open(key, s)
	if err != nil {
		return err
	}
	if p.TenantID != tenant {
		return policy.ErrWrongTenant
	}
	if p.Version <= 0 || p.Version > maxAmount {
		return fmt.Errorf("policy version %d is out of range", p.Version)
	}
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	reply, err := b.run(ctx, bundleScript, tenant, args{
		Version: p.Version, SHA: p.PolicySHA256, Lease: p.LeaseExpiresAt.UnixMilli(), Bundle: string(data),
	})
	if err != nil {
		return err
	}
	switch {
	case len(reply) == 1 && reply[0] == "OLD":
		return nil // a newer version is out already
	case len(reply) == 1 && reply[0] == "CONFLICT":
		return fmt.Errorf("another policy was already published as version %d", p.Version)
	case len(reply) != 1 || reply[0] != "OK":
		return refusal(reply)
	}
	return b.announce(ctx, PolicyStream, tenant)
}

// LatestBundle returns a tenant's current policy, which the caller must verify.
func (b *Bus) LatestBundle(ctx context.Context, tenant contracts.TenantID) (contracts.SignedBundle, error) {
	var s contracts.SignedBundle
	data, err := b.rdb.HGet(ctx, tenantPrefix(tenant)+"bundle:latest", "bundle").Bytes()
	if errors.Is(err, goredis.Nil) {
		return s, policy.ErrNoBundle
	}
	if err != nil {
		return s, unavailable(err)
	}
	return s, decodeStrict(data, &s)
}

// SetKillSwitch turns a target off or on, and tells the runtimes. A change with a lower
// version than the last one for the same target does nothing. Turning a target off also
// releases its calls that wait to be sent, which are returned.
func (b *Bus) SetKillSwitch(ctx context.Context, tenant contracts.TenantID, k engine.KillSwitch, version int64) ([]Swept, error) {
	target, err := k.Target.Key()
	if err != nil {
		return nil, err
	}
	if version <= 0 || version > maxAmount {
		return nil, errors.New("a kill-switch needs a version")
	}
	released, err := b.sweep(ctx, revokeScript, tenant, args{Target: target, On: k.On, Version: version})
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(k)
	if err != nil {
		return released, err
	}
	return released, b.announce(ctx, KillSwitchStream, tenant, "change", string(data), "version", strconv.FormatInt(version, 10))
}

// KillSwitches returns all of a tenant's switches, for engine.Revocations.Load. It fails if
// Redis has lost the tenant's data.
func (b *Bus) KillSwitches(ctx context.Context, tenant contracts.TenantID) (map[string]engine.Switch, error) {
	pipe := b.rdb.TxPipeline()
	ready := pipe.Exists(ctx, tenantPrefix(tenant)+"coord:ready")
	on := pipe.HGetAll(ctx, tenantPrefix(tenant)+"revoked")
	versions := pipe.HGetAll(ctx, tenantPrefix(tenant)+"revoked:version")
	if _, err := pipe.Exec(ctx); err != nil {
		return nil, unavailable(err)
	}
	if ready.Val() == 0 {
		return nil, engine.ErrCoordUninitialized
	}
	switches := map[string]engine.Switch{}
	for target, text := range versions.Val() {
		version, err := strconv.ParseInt(text, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("kill-switch %s: %w", target, err)
		}
		switches[target] = engine.Switch{On: on.Val()[target] != "", Version: version}
	}
	return switches, nil
}

func (b *Bus) announce(ctx context.Context, stream string, tenant contracts.TenantID, fields ...string) error {
	if tenant.IsZero() {
		return errors.New("a tenant is required")
	}
	err := b.rdb.XAdd(ctx, &goredis.XAddArgs{
		Stream: stream, MaxLen: maxEvents, Approx: true, Values: append([]string{tidField, tenant.String()}, fields...),
	}).Err()
	if err != nil {
		return unavailable(err)
	}
	return nil
}

// Change tells a runtime that something about a tenant is new.
type Change struct {
	Tenant contracts.TenantID
	// KillSwitch and Version are set on KillSwitchStream. A lower version than the last
	// one for the same target is out of date.
	KillSwitch *engine.KillSwitch
	Version    int64
}

// Follower reads one stream of changes. Every runtime has its own, so each sees them all.
// The two streams need one each, because a Redis Cluster may keep them on different nodes.
type Follower struct {
	bus    *Bus
	stream string
	last   string
}

// Follow starts after the newest change. Load the current state afterwards, not before, or
// a change in between is missed.
func (b *Bus) Follow(ctx context.Context, stream string) (*Follower, error) {
	newest, err := b.rdb.XRevRangeN(ctx, stream, "+", "-", 1).Result()
	if err != nil {
		return nil, unavailable(err)
	}
	f := &Follower{bus: b, stream: stream, last: "0"}
	if len(newest) > 0 {
		f.last = newest[0].ID
	}
	return f, nil
}

// Next waits up to block for changes. An entry that cannot be trusted is left out and
// reported in the error, next to the good ones.
func (f *Follower) Next(ctx context.Context, block time.Duration) ([]Change, error) {
	streams, err := f.bus.rdb.XRead(ctx, &goredis.XReadArgs{Streams: []string{f.stream, f.last}, Count: 100, Block: block}).Result()
	if errors.Is(err, goredis.Nil) {
		return nil, nil
	}
	if err != nil {
		return nil, unavailable(err)
	}
	var changes []Change
	var refused error
	for _, s := range streams {
		for _, m := range s.Messages {
			f.last = m.ID
			c, err := f.parse(m)
			if err != nil {
				refused = errors.Join(refused, fmt.Errorf("refused entry %s of %s: %w", m.ID, f.stream, err))
				continue
			}
			changes = append(changes, c)
		}
	}
	return changes, refused
}

func (f *Follower) parse(m goredis.XMessage) (Change, error) {
	tenant, err := entryTenant(m)
	if err != nil {
		return Change{}, err
	}
	c := Change{Tenant: tenant}
	if f.stream != KillSwitchStream {
		return c, nil
	}
	c.KillSwitch = new(engine.KillSwitch)
	if err := decodeStrict([]byte(field(m, "change")), c.KillSwitch); err != nil {
		return Change{}, err
	}
	if _, err := c.KillSwitch.Target.Key(); err != nil {
		return Change{}, err
	}
	c.Version, err = strconv.ParseInt(field(m, "version"), 10, 64)
	return c, err
}

func field(m goredis.XMessage, name string) string {
	s, _ := m.Values[name].(string)
	return s
}

func entryTenant(m goredis.XMessage) (contracts.TenantID, error) {
	return contracts.ParseTenantID(field(m, tidField))
}
