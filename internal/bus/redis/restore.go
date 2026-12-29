package redis

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	goredis "github.com/redis/go-redis/v9"

	"github.com/authreins/ztg/internal/engine"
	"github.com/authreins/ztg/pkg/contracts"
)

const (
	restoreBatch = 200
	// maxRestore is how long one restore may take.
	maxRestore = 10 * time.Minute
)

type pastArg struct {
	ID      string     `json:"id"`
	Audit   string     `json:"audit"`
	Agent   string     `json:"agent"`
	Print   string     `json:"print,omitempty"`
	Cents   int64      `json:"cents"`
	Quotas  []quotaArg `json:"quotas"`
	InDoubt bool       `json:"in_doubt"`
	Sent    int64      `json:"sent"`
}

// Ready reports whether a tenant's data is complete. If not, Redis has lost it, or the
// tenant is new.
func (b *Bus) Ready(ctx context.Context, tenant contracts.TenantID) (bool, error) {
	n, err := b.rdb.Exists(ctx, tenantPrefix(tenant)+"coord:ready").Result()
	if err != nil {
		return false, unavailable(err)
	}
	return n == 1, nil
}

// Restore makes a tenant's data complete again. load restores everything else, such as the
// kill-switches, and returns the calls that still matter. Only then are writes allowed
// again. Several replicas may restore the same tenant at once.
func (b *Bus) Restore(ctx context.Context, tenant contracts.TenantID, load func(context.Context) ([]engine.PastCall, error)) error {
	ctx, cancel := context.WithTimeout(ctx, maxRestore)
	defer cancel()
	id := rand.Text()
	if err := b.restore(ctx, tenant, args{ID: id, On: true, Hold: maxRestore.Milliseconds()}); err != nil {
		return err
	}
	calls, err := load(ctx)
	if err != nil {
		return err
	}
	past := make([]pastArg, len(calls))
	for i, c := range calls {
		if past[i], err = pastCall(tenant, c); err != nil {
			return err
		}
	}
	for batch := range slices.Chunk(past, restoreBatch) {
		if err := b.restore(ctx, tenant, args{ID: id, Calls: batch, Keep: minKeep.Milliseconds()}); err != nil {
			return err
		}
	}
	return b.restore(ctx, tenant, args{ID: id, Done: true})
}

func (b *Bus) restore(ctx context.Context, tenant contracts.TenantID, a args) error {
	reply, err := b.run(ctx, restoreScript, tenant, a)
	if err != nil {
		return err
	}
	if len(reply) == 1 && reply[0] == "OK" {
		return nil
	}
	return refusal(reply)
}

func pastCall(tenant contracts.TenantID, c engine.PastCall) (pastArg, error) {
	p := pastArg{
		ID: c.ID.String(), Audit: c.AuditID.String(), Agent: c.Agent.String(), Quotas: []quotaArg{},
		InDoubt: c.State == contracts.StateInDoubt, Sent: c.SentAt.UnixMilli(),
	}
	if c.Write {
		p.Print = fingerprint(engine.ReserveRequest{Agent: c.Agent, Connector: c.Connector, Tool: c.Tool, ArgsSHA256: c.ArgsSHA256})
	}
	if c.Amount != nil {
		p.Cents = int64(*c.Amount)
	}
	for name, seconds := range c.Quotas {
		q := contracts.Quota{WindowSeconds: seconds}
		scope, id, _ := strings.Cut(name, ":")
		switch scope {
		case "org":
			q.Scope = contracts.QuotaScopeOrg
		case "agent":
			q.Scope = contracts.QuotaScopeAgent
		default:
			return p, fmt.Errorf("reservation %s has an unknown quota %q", c.ID, name)
		}
		q.ID = id
		p.Quotas = append(p.Quotas, quotaArg{Key: bucketKey(tenant, c.Agent, q), Window: seconds * 1000})
	}
	return p, nil
}

// States returns the state of every reservation that Redis still knows.
func (b *Bus) States(ctx context.Context, tenant contracts.TenantID, ids []contracts.ReservationID) (map[contracts.ReservationID]contracts.ReservationState, error) {
	states := map[contracts.ReservationID]contracts.ReservationState{}
	if len(ids) == 0 {
		return states, nil
	}
	pipe := b.rdb.Pipeline()
	replies := make([]*goredis.StringCmd, len(ids))
	for i, id := range ids {
		replies[i] = pipe.HGet(ctx, tenantPrefix(tenant)+"res:"+id.String(), "state")
	}
	if _, err := pipe.Exec(ctx); err != nil && !errors.Is(err, goredis.Nil) {
		return nil, unavailable(err)
	}
	for i, r := range replies {
		text, err := r.Result()
		if errors.Is(err, goredis.Nil) {
			continue
		}
		if err != nil {
			return nil, unavailable(err)
		}
		var s contracts.ReservationState
		if err := s.UnmarshalText([]byte(text)); err != nil {
			return nil, err
		}
		states[ids[i]] = s
	}
	return states, nil
}
