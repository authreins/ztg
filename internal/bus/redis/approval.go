package redis

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/authreins/ztg/internal/engine"
	"github.com/authreins/ztg/pkg/contracts"
)

// approvalPoll is how often a waiting call looks for an answer itself, in case the
// message about it got lost.
const approvalPoll = 3 * time.Second

// Decide records a person's answer. Only the first one counts, and only until the request
// expires.
func (b *Bus) Decide(ctx context.Context, tenant contracts.TenantID, d engine.Decision) error {
	if d.ID.IsZero() || d.Approved && len(d.Permit) == 0 {
		return errors.New("incomplete decision")
	}
	reply, err := b.run(ctx, decideScript, tenant, args{Approval: d.ID.String(), On: d.Approved, Permit: string(d.Permit)})
	if err != nil {
		return err
	}
	if len(reply) == 1 && reply[0] == "OK" {
		return nil
	}
	return refusal(reply)
}

// Approval returns a request's state, and its permit once it is approved. The caller must
// verify the permit. A request that is not there anymore counts as expired.
func (b *Bus) Approval(ctx context.Context, tenant contracts.TenantID, id contracts.ApprovalID) (contracts.Approval, []byte, error) {
	values, err := b.rdb.HMGet(ctx, tenantPrefix(tenant)+"hitl_state:"+id.String(), "state", "deadline", "permit").Result()
	if err != nil {
		return contracts.Approval{}, nil, unavailable(err)
	}
	state, _ := values[0].(string)
	deadline, _ := values[1].(string)
	permit, _ := values[2].(string)
	if state == "" {
		return contracts.Approval{ID: id, State: contracts.ApprovalExpired}, nil, nil
	}
	a, err := parseApproval(id.String(), state, deadline)
	return a, []byte(permit), err
}

// AwaitApproval waits until a request is no longer pending. If ctx ends first, the request
// stays open and an identical call can still pick up the answer.
//
// shortcut: one Redis connection per waiting call, revisit if the runtime's limit on held
// approvals grows beyond a few hundred.
func (b *Bus) AwaitApproval(ctx context.Context, tenant contracts.TenantID, id contracts.ApprovalID) (contracts.Approval, []byte, error) {
	sub := b.rdb.Subscribe(ctx, tenantPrefix(tenant)+"hitl:"+id.String())
	defer func() { _ = sub.Close() }()
	wake := sub.Channel()
	tick := time.NewTicker(b.poll)
	defer tick.Stop()
	for {
		a, permit, err := b.Approval(ctx, tenant, id)
		if ctx.Err() != nil {
			return contracts.Approval{}, nil, ctx.Err()
		}
		if err != nil || a.State != contracts.ApprovalPending {
			return a, permit, err
		}
		select {
		case <-ctx.Done():
		case <-wake:
		case <-tick.C:
		}
	}
}

func parseApproval(id, state, deadline string) (contracts.Approval, error) {
	var a contracts.Approval
	if err := a.ID.UnmarshalText([]byte(id)); err != nil {
		return a, err
	}
	if err := a.State.UnmarshalText([]byte(state)); err != nil {
		return a, err
	}
	ms, err := strconv.ParseInt(deadline, 10, 64)
	a.ExpiresAt = time.UnixMilli(ms).UTC()
	return a, err
}
