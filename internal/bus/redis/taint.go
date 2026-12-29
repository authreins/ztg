package redis

import (
	"context"
	"time"

	goredis "github.com/redis/go-redis/v9"

	"github.com/authreins/ztg/internal/engine"
	"github.com/authreins/ztg/pkg/contracts"
)

// taintTTL is how long an agent counts as tainted after it read untrusted content.
const taintTTL = 30 * time.Minute

// An agent's taints are one hash with a field per person, each with its own expiry, so an
// operator can clear them all at once.
func taintKey(tenant contracts.TenantID, agent contracts.AgentID) string {
	return tenantPrefix(tenant) + "taint:agent:" + agent.String()
}

// taintField separates the people behind a shared bot. human is empty for other agents.
func taintField(human string) string {
	if human == "" {
		return "agent"
	}
	return "human:" + human
}

// Taint marks that an agent read untrusted content, for the next 30 minutes. For a shared
// bot, human is the person it acts for, if known.
func (b *Bus) Taint(ctx context.Context, tenant contracts.TenantID, agent contracts.AgentID, human string) error {
	err := b.rdb.HSetEXWithArgs(ctx, taintKey(tenant, agent),
		&goredis.HSetEXOptions{ExpirationType: goredis.HSetEXExpirationPX, ExpirationVal: taintTTL.Milliseconds()}, taintField(human), "1").Err()
	if err != nil {
		return unavailable(err)
	}
	return nil
}

// Tainted reports whether an agent read untrusted content. If it fails, the caller must
// treat the agent as tainted.
func (b *Bus) Tainted(ctx context.Context, tenant contracts.TenantID, agent contracts.AgentID, human string) (bool, error) {
	pipe := b.rdb.Pipeline()
	ready := pipe.Exists(ctx, tenantPrefix(tenant)+"coord:ready")
	tainted := pipe.HExists(ctx, taintKey(tenant, agent), taintField(human))
	if _, err := pipe.Exec(ctx); err != nil {
		return true, unavailable(err)
	}
	if ready.Val() == 0 {
		return true, engine.ErrCoordUninitialized // the taint may be lost
	}
	return tainted.Val(), nil
}

// AnyTaint reports whether an agent is tainted for anyone it acts for, to show it to people.
func (b *Bus) AnyTaint(ctx context.Context, tenant contracts.TenantID, agent contracts.AgentID) (bool, error) {
	pipe := b.rdb.Pipeline()
	ready := pipe.Exists(ctx, tenantPrefix(tenant)+"coord:ready")
	fields := pipe.HKeys(ctx, taintKey(tenant, agent)) // unlike HLEN, it never counts expired ones
	if _, err := pipe.Exec(ctx); err != nil {
		return true, unavailable(err)
	}
	if ready.Val() == 0 {
		return true, engine.ErrCoordUninitialized
	}
	return len(fields.Val()) > 0, nil
}

// ClearTaint removes an agent's taint for everyone it acts for.
func (b *Bus) ClearTaint(ctx context.Context, tenant contracts.TenantID, agent contracts.AgentID) error {
	if err := b.rdb.Del(ctx, taintKey(tenant, agent)).Err(); err != nil {
		return unavailable(err)
	}
	return nil
}
