package redis

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	goredis "github.com/redis/go-redis/v9"

	"github.com/authreins/ztg/internal/engine"
	"github.com/authreins/ztg/pkg/contracts"
)

const (
	// maxAmount keeps sums exact inside Lua. In cents it is 45 trillion.
	maxAmount = 1 << 52
	// minKeep is how long an unsettled call blocks an identical one, if its quota windows
	// are shorter.
	minKeep = 24 * time.Hour
)

type quotaArg struct {
	Key      string `json:"key"`
	ID       string `json:"id"`
	Window   int64  `json:"window"`
	MaxCalls *int64 `json:"max_calls,omitempty"`
	MaxCents *int64 `json:"max_cents,omitempty"`
}

// Reserve sets budget aside in all of the call's quotas, or in none of them.
func (b *Bus) Reserve(ctx context.Context, r engine.ReserveRequest) (engine.Reserved, error) {
	if r.ID.IsZero() || r.AuditID.IsZero() || r.Agent.IsZero() || r.Token.IsZero() || r.Hold < time.Millisecond {
		return engine.Reserved{}, errors.New("incomplete reservation request")
	}
	a := args{
		ID: r.ID.String(), Audit: r.AuditID.String(), Agent: r.Agent.String(), Token: r.Token.String(),
		Write: r.Write, RetrySafe: r.RetrySafe, Quotas: []quotaArg{}, Hold: r.Hold.Milliseconds(),
	}
	if !r.Approval.IsZero() {
		a.Approval = r.Approval.String()
	}
	if r.Write || !r.Approval.IsZero() {
		if r.Connector == "" || r.Tool == "" || r.ArgsSHA256 == "" {
			return engine.Reserved{}, errors.New("incomplete reservation request")
		}
		a.Print = fingerprint(r)
	}
	if r.Amount != nil {
		if *r.Amount < 0 || *r.Amount > maxAmount {
			return engine.Reserved{}, fmt.Errorf("amount %d is out of range", *r.Amount)
		}
		a.Cents = int64(*r.Amount)
	}
	keep := minKeep
	for _, quota := range r.Quotas {
		if quota.MaxCents != nil && r.Amount == nil {
			return engine.Reserved{}, fmt.Errorf("quota %s needs an amount", quota.ID)
		}
		window := time.Duration(quota.WindowSeconds) * time.Second
		if window <= 0 {
			return engine.Reserved{}, fmt.Errorf("quota %s has no window", quota.ID)
		}
		keep = max(keep, window)
		arg := quotaArg{Key: bucketKey(r.Tenant, r.Agent, quota), ID: quota.ID, Window: window.Milliseconds(), MaxCalls: quota.MaxCalls}
		if quota.MaxCents != nil {
			arg.MaxCents = new(min(int64(*quota.MaxCents), maxAmount))
		}
		a.Quotas = append(a.Quotas, arg)
	}
	a.Keep = keep.Milliseconds()

	reply, err := b.run(ctx, reserveScript, r.Tenant, a)
	if err != nil {
		return engine.Reserved{}, err
	}
	switch {
	case len(reply) == 3 && (reply[0] == "OK" || reply[0] == "RETRY"), len(reply) == 6 && (reply[0] == "HELD" || reply[0] == "DENIED"):
		return parseReserved(reply)
	case len(reply) > 1 && reply[0] == "FULL":
		return engine.Reserved{}, &engine.QuotaError{RuleIDs: reply[1:]}
	}
	return engine.Reserved{}, refusal(reply)
}

func parseReserved(reply []string) (engine.Reserved, error) {
	id, err := contracts.ParseReservationID(reply[1])
	if err != nil {
		return engine.Reserved{}, err
	}
	auditID, err := contracts.ParseAuditID(reply[2])
	if err != nil {
		return engine.Reserved{}, err
	}
	r := engine.Reserved{ID: id, AuditID: auditID, Retry: reply[0] == "RETRY"}
	if len(reply) == 3 {
		return r, nil
	}
	approval, err := parseApproval(reply[3], reply[4], reply[5])
	if err != nil {
		return engine.Reserved{}, err
	}
	if reply[0] == "DENIED" {
		return engine.Reserved{}, &engine.DeniedError{Approval: approval}
	}
	r.Approval = &approval
	return r, nil
}

// Send marks a reservation as sent. The call may go out only if this succeeds, and then
// must be settled. It checks the kill-switch once more.
func (b *Bus) Send(ctx context.Context, r engine.SendRequest) error {
	if r.ID.IsZero() || r.Agent.IsZero() || r.Token.IsZero() || r.Timeout < time.Millisecond {
		return errors.New("incomplete send request")
	}
	reply, err := b.run(ctx, sendScript, r.Tenant, args{
		ID: r.ID.String(), Agent: r.Agent.String(), Token: r.Token.String(), Timeout: r.Timeout.Milliseconds(), Attempt: rand.Text(),
	})
	if err != nil {
		return err
	}
	if len(reply) == 1 && reply[0] == "OK" {
		return nil
	}
	return refusal(reply)
}

// Settle records how a call ended and returns the state that the reservation is now in.
// That is still in doubt when a retry of a call in doubt is refused.
func (b *Bus) Settle(ctx context.Context, tenant contracts.TenantID, id contracts.ReservationID, to contracts.ReservationState) (contracts.ReservationState, error) {
	return b.settle(ctx, tenant, id, to, args{})
}

// Cancel releases a call that was not sent. If it was, such as by another runtime that picked
// up the same approval, Cancel changes nothing. It returns the state either way.
func (b *Bus) Cancel(ctx context.Context, tenant contracts.TenantID, id contracts.ReservationID) (contracts.ReservationState, error) {
	return b.settle(ctx, tenant, id, contracts.StateReleased, args{Unsent: true})
}

// Reconcile ends a call in doubt, once someone has found out whether it happened.
func (b *Bus) Reconcile(ctx context.Context, tenant contracts.TenantID, id contracts.ReservationID, happened bool) error {
	to := contracts.StateReleased
	if happened {
		to = contracts.StateCommitted
	}
	_, err := b.settle(ctx, tenant, id, to, args{Reconcile: true})
	return err
}

func (b *Bus) settle(ctx context.Context, tenant contracts.TenantID, id contracts.ReservationID, to contracts.ReservationState, a args) (contracts.ReservationState, error) {
	name, err := to.MarshalText()
	if err != nil {
		return 0, err
	}
	if to == contracts.StateReserved {
		return 0, errors.New("a reservation cannot be settled as reserved")
	}
	a.ID, a.To = id.String(), string(name)
	reply, err := b.run(ctx, settleScript, tenant, a)
	if err != nil {
		return 0, err
	}
	if len(reply) == 2 && reply[0] == "OK" {
		var state contracts.ReservationState
		return state, state.UnmarshalText([]byte(reply[1]))
	}
	return 0, refusal(reply)
}

// Swept is a reservation that Sweep or a kill-switch has moved.
type Swept struct {
	ID    contracts.ReservationID
	State contracts.ReservationState
}

// Sweep settles up to 100 of a tenant's overdue reservations, which a stopped runtime left
// behind. It never touches a call that is already in doubt.
func (b *Bus) Sweep(ctx context.Context, tenant contracts.TenantID) ([]Swept, error) {
	return b.sweep(ctx, sweepScript, tenant, args{})
}

func (b *Bus) sweep(ctx context.Context, s *goredis.Script, tenant contracts.TenantID, a args) ([]Swept, error) {
	reply, err := b.run(ctx, s, tenant, a)
	if err != nil {
		return nil, err
	}
	out := make([]Swept, len(reply)/2)
	for i := range out {
		if out[i].ID, err = contracts.ParseReservationID(reply[2*i]); err != nil {
			return nil, err
		}
		if err := out[i].State.UnmarshalText([]byte(reply[2*i+1])); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func refusal(reply []string) error {
	switch {
	case len(reply) == 1 && reply[0] == "UNINITIALIZED":
		return engine.ErrCoordUninitialized
	case len(reply) == 1 && reply[0] == "REVOKED":
		return engine.ErrRevoked
	case len(reply) == 1 && reply[0] == "NOT_APPROVED":
		return engine.ErrNotApproved
	case len(reply) == 1 && reply[0] == "NOT_RESERVED":
		return engine.ErrNotReserved
	case len(reply) == 3 && (reply[0] == "RUNNING" || reply[0] == "IN_DOUBT"):
		earlier, err := contracts.ParseReservationID(reply[1])
		if err != nil {
			return err
		}
		auditID, err := contracts.ParseAuditID(reply[2])
		if err != nil {
			return err
		}
		return &engine.ConflictError{Earlier: earlier, AuditID: auditID, Running: reply[0] == "RUNNING"}
	}
	return fmt.Errorf("%w: unexpected reply %q", engine.ErrCoordUnavailable, reply)
}

func bucketKey(tenant contracts.TenantID, agent contracts.AgentID, q contracts.Quota) string {
	if q.Scope == contracts.QuotaScopeAgent {
		return tenantPrefix(tenant) + "quota:agent:" + agent.String() + ":" + q.ID
	}
	return tenantPrefix(tenant) + "quota:org:" + q.ID
}

// fingerprint identifies a repeated call. The parts are JSON-encoded, so no two
// combinations of them can look the same.
func fingerprint(r engine.ReserveRequest) string {
	data, _ := json.Marshal([]string{r.Agent.String(), r.Connector, r.Tool, r.ArgsSHA256})
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
