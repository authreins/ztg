package redis

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	goredis "github.com/redis/go-redis/v9"

	"github.com/authreins/ztg/internal/engine"
	"github.com/authreins/ztg/pkg/contracts"
)

//go:embed scripts/*.lua
var scriptFiles embed.FS

func script(name string) *goredis.Script {
	src := ""
	for _, file := range []string{"common", name} {
		data, err := scriptFiles.ReadFile("scripts/" + file + ".lua")
		if err != nil {
			panic(err) // the file is missing from the binary
		}
		src += string(data) + "\n"
	}
	return goredis.NewScript(src)
}

var (
	reserveScript = script("reserve")
	sendScript    = script("send")
	settleScript  = script("settle")
	sweepScript   = script("sweep")
	revokeScript  = script("revoke")
)

const (
	// maxAmount keeps sums exact inside Lua. In cents it is 45 trillion.
	maxAmount = 1 << 52
	// minKeep is how long an unsettled call blocks an identical one, if its quota windows
	// are shorter.
	minKeep = 24 * time.Hour
)

// Quotas keeps every tenant's budgets in Redis. Each operation is one atomic script, so
// parallel calls on any number of runtimes cannot overspend.
type Quotas struct {
	rdb goredis.UniversalClient
	now func() time.Time // for tests; nil means Redis's own clock
}

func NewQuotas(rdb goredis.UniversalClient) *Quotas { return &Quotas{rdb: rdb} }

// tenantPrefix starts every key of a tenant. The braces are part of the key: they keep a
// tenant's keys together in a Redis Cluster, which scripts need.
func tenantPrefix(id contracts.TenantID) string { return "ztg:{" + id.String() + "}:" }

type quotaArg struct {
	Key      string `json:"key"`
	ID       string `json:"id"`
	Window   int64  `json:"window"`
	MaxCalls *int64 `json:"max_calls,omitempty"`
	MaxCents *int64 `json:"max_cents,omitempty"`
}

// args is the input of every script. Durations and times are in milliseconds.
type args struct {
	Now       int64      `json:"now,omitempty"`
	ID        string     `json:"id,omitempty"`
	Audit     string     `json:"audit,omitempty"`
	Agent     string     `json:"agent,omitempty"`
	Token     string     `json:"token,omitempty"`
	Print     string     `json:"print,omitempty"`
	Write     bool       `json:"write"`
	RetrySafe bool       `json:"retry_safe"`
	Quotas    []quotaArg `json:"quotas"`
	Cents     int64      `json:"cents"`
	Hold      int64      `json:"hold,omitempty"`
	Keep      int64      `json:"keep,omitempty"`
	Attempt   string     `json:"attempt,omitempty"`
	Timeout   int64      `json:"timeout,omitempty"`
	To        string     `json:"to,omitempty"`
	Reconcile bool       `json:"reconcile"`
	Target    string     `json:"target,omitempty"`
	On        bool       `json:"on"`
	Version   int64      `json:"version,omitempty"`
}

// Reserve sets budget aside in all of the call's quotas, or in none of them.
func (q *Quotas) Reserve(ctx context.Context, r engine.ReserveRequest) (engine.Reserved, error) {
	if r.ID.IsZero() || r.AuditID.IsZero() || r.Agent.IsZero() || r.Token.IsZero() || r.Hold < time.Millisecond {
		return engine.Reserved{}, errors.New("incomplete reservation request")
	}
	a := args{
		ID: r.ID.String(), Audit: r.AuditID.String(), Agent: r.Agent.String(), Token: r.Token.String(),
		Write: r.Write, RetrySafe: r.RetrySafe, Quotas: []quotaArg{}, Hold: r.Hold.Milliseconds(),
	}
	if r.Write {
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

	reply, err := q.run(ctx, reserveScript, r.Tenant, a)
	if err != nil {
		return engine.Reserved{}, err
	}
	switch {
	case len(reply) == 2 && (reply[0] == "OK" || reply[0] == "RETRY"):
		id, err := contracts.ParseReservationID(reply[1])
		return engine.Reserved{ID: id, Retry: reply[0] == "RETRY"}, err
	case len(reply) > 1 && reply[0] == "FULL":
		return engine.Reserved{}, &engine.QuotaError{RuleIDs: reply[1:]}
	}
	return engine.Reserved{}, refusal(reply)
}

// Send marks a reservation as sent. The call may go out only if this succeeds, and then
// must be settled. It checks the kill-switch once more.
func (q *Quotas) Send(ctx context.Context, r engine.SendRequest) error {
	if r.ID.IsZero() || r.Agent.IsZero() || r.Token.IsZero() || r.Timeout < time.Millisecond {
		return errors.New("incomplete send request")
	}
	reply, err := q.run(ctx, sendScript, r.Tenant, args{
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
func (q *Quotas) Settle(ctx context.Context, tenant contracts.TenantID, id contracts.ReservationID, to contracts.ReservationState) (contracts.ReservationState, error) {
	return q.settle(ctx, tenant, id, to, false)
}

// Reconcile ends a call in doubt, once someone has found out whether it happened.
func (q *Quotas) Reconcile(ctx context.Context, tenant contracts.TenantID, id contracts.ReservationID, happened bool) error {
	to := contracts.StateReleased
	if happened {
		to = contracts.StateCommitted
	}
	_, err := q.settle(ctx, tenant, id, to, true)
	return err
}

func (q *Quotas) settle(ctx context.Context, tenant contracts.TenantID, id contracts.ReservationID, to contracts.ReservationState, reconcile bool) (contracts.ReservationState, error) {
	name, err := to.MarshalText()
	if err != nil {
		return 0, err
	}
	if to == contracts.StateReserved {
		return 0, errors.New("a reservation cannot be settled as reserved")
	}
	reply, err := q.run(ctx, settleScript, tenant, args{ID: id.String(), To: string(name), Reconcile: reconcile})
	if err != nil {
		return 0, err
	}
	if len(reply) == 2 && reply[0] == "OK" {
		var state contracts.ReservationState
		return state, state.UnmarshalText([]byte(reply[1]))
	}
	return 0, refusal(reply)
}

// Swept is a reservation that Sweep has moved.
type Swept struct {
	ID    contracts.ReservationID
	State contracts.ReservationState
}

// Sweep settles up to 100 of a tenant's overdue reservations, which a stopped runtime left
// behind. It never touches a call that is already in doubt.
func (q *Quotas) Sweep(ctx context.Context, tenant contracts.TenantID) ([]Swept, error) {
	reply, err := q.run(ctx, sweepScript, tenant, args{})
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

// Target is what a kill-switch turns off.
type Target string

// TargetTenant stops every agent of the tenant.
const TargetTenant Target = "tenant"

func TargetAgent(id contracts.AgentID) Target { return Target("agent:" + id.String()) }
func TargetToken(id contracts.TokenID) Target { return Target("token:" + id.String()) }

// SetRevoked turns a kill-switch on or off. A change with a lower version than the last one
// for the same target does nothing.
func (q *Quotas) SetRevoked(ctx context.Context, tenant contracts.TenantID, target Target, on bool, version int64) error {
	if target == "" || version <= 0 || version > maxAmount {
		return errors.New("a kill-switch needs a target and a version")
	}
	_, err := q.run(ctx, revokeScript, tenant, args{Target: string(target), On: on, Version: version})
	return err
}

func (q *Quotas) run(ctx context.Context, s *goredis.Script, tenant contracts.TenantID, a args) ([]string, error) {
	if tenant.IsZero() {
		return nil, errors.New("a tenant is required")
	}
	if q.now != nil {
		a.Now = q.now().UnixMilli()
	}
	arg, err := json.Marshal(a)
	if err != nil {
		return nil, err
	}
	reply, err := s.Run(ctx, q.rdb, []string{tenantPrefix(tenant) + "coord:ready"}, arg).StringSlice()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", engine.ErrCoordUnavailable, err)
	}
	return reply, nil
}

func refusal(reply []string) error {
	switch {
	case len(reply) == 1 && reply[0] == "UNINITIALIZED":
		return engine.ErrCoordUninitialized
	case len(reply) == 1 && reply[0] == "REVOKED":
		return engine.ErrRevoked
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
