package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/authreins/ztg/internal/audit"
	"github.com/authreins/ztg/internal/auth"
	"github.com/authreins/ztg/internal/policy"
	"github.com/authreins/ztg/pkg/contracts"
)

const (
	// DefaultHold is how long a call waits for a person before the agent has to ask again.
	DefaultHold = 45 * time.Second
	// DefaultApprovalTTL is how long a person has to answer.
	DefaultApprovalTTL = 30 * time.Minute
	// DefaultCallTimeout is how long an upstream call may take.
	DefaultCallTimeout = 60 * time.Second
	// DefaultMaxHeld keeps one tenant from filling a runtime with waiting calls.
	DefaultMaxHeld = 100

	// sendWindow is how long a reservation without approval may take to be sent.
	sendWindow = time.Minute
	// settleMargin keeps a sweep from judging a call that is just being settled.
	settleMargin = 30 * time.Second
	// retryAfter tells an agent how long to wait before it asks for an answer again.
	retryAfter = 15 * time.Second
	// taintMemory is as long as the taint in Redis.
	taintMemory = 30 * time.Minute
)

var (
	// ErrAuditUnavailable means a write was stopped because it could not be audited.
	ErrAuditUnavailable = errors.New("audit queue is unavailable")
	// ErrUpstreamUnavailable means the upstream did not say what its tools are.
	ErrUpstreamUnavailable = errors.New("upstream is unavailable")
	// ErrSecretUnavailable means the connector's key could not be fetched.
	ErrSecretUnavailable = errors.New("the connector's key is unavailable")
)

// Bus is what the engine needs from Redis. internal/bus/redis implements it.
type Bus interface {
	Reserve(ctx context.Context, r ReserveRequest) (Reserved, error)
	Send(ctx context.Context, r SendRequest) error
	// Cancel releases a call unless it was sent, and returns its state either way.
	Cancel(ctx context.Context, tenant contracts.TenantID, id contracts.ReservationID) (contracts.ReservationState, error)
	Settle(ctx context.Context, tenant contracts.TenantID, id contracts.ReservationID, to contracts.ReservationState) (contracts.ReservationState, error)
	Approval(ctx context.Context, tenant contracts.TenantID, id contracts.ApprovalID) (contracts.Approval, []byte, error)
	AwaitApproval(ctx context.Context, tenant contracts.TenantID, id contracts.ApprovalID) (contracts.Approval, []byte, error)
	Taint(ctx context.Context, tenant contracts.TenantID, agent contracts.AgentID, human string) error
	Tainted(ctx context.Context, tenant contracts.TenantID, agent contracts.AgentID, human string) (bool, error)
	AppendAudit(ctx context.Context, e contracts.AuditEvent) error
}

// Engine decides about tool calls and accounts for them.
type Engine struct {
	Bus Bus
	// Policy returns a tenant's policy while its lease lasts.
	Policy      func(contracts.TenantID) (*policy.Compiled, error)
	Revocations *Revocations
	// PermitKey verifies approvals.
	PermitKey auth.PublicKey
	Log       *slog.Logger
	Now       func() time.Time

	// Usually DefaultHold, DefaultApprovalTTL and DefaultCallTimeout.
	Hold, ApprovalTTL, CallTimeout time.Duration
	// MaxHeld is how many calls of one tenant may wait for a person at once. Any more get
	// their PENDING_APPROVAL right away.
	MaxHeld int

	taints sync.Map // taintID to time.Time, see markTaint

	countMu sync.Mutex
	held    map[contracts.TenantID]int
	dropped map[contracts.TenantID]int64
}

// DroppedAudits counts a tenant's events that could not be queued. Those calls still ran, or
// were denied anyway.
func (e *Engine) DroppedAudits(tenant contracts.TenantID) int64 {
	e.countMu.Lock()
	defer e.countMu.Unlock()
	return e.dropped[tenant]
}

// Waiting counts a tenant's calls that wait for a person.
func (e *Engine) Waiting(tenant contracts.TenantID) int {
	e.countMu.Lock()
	defer e.countMu.Unlock()
	return e.held[tenant]
}

// Call is one tool call of a verified agent.
type Call struct {
	Agent     auth.Delegation
	Connector string
	Tool      string
	// Args must come from policy.ParseArgs. The call must go out with exactly these.
	Args map[string]any
	// Definition returns the hash of the tool's definition as the upstream offers it now, or
	// "" if it does not offer the tool. Only the approved definition may be called. It returns
	// ErrUpstreamUnavailable or ErrSecretUnavailable if it cannot tell.
	Definition func(context.Context, *policy.Connector) (string, error)
	// Unclear is set if the request cannot be read for certain, and says why. The call is then
	// refused and recorded. Args need not be the agent's in that case.
	Unclear string
	// OnWait may be nil. It is called when the call starts to wait for a person.
	OnWait func()
}

// Dispatch is what an allowed call needs on its way out.
type Dispatch struct {
	// Connector is the one that the policy was checked for, just now.
	Connector *policy.Connector
	// IdempotencyKey is empty if the call is not tracked.
	IdempotencyKey string
}

// Result is what became of a call.
type Result struct {
	AuditID contracts.AuditID
	// Deny is set if the call did not go out.
	Deny *contracts.GracefulDenyPayload
	// Outcome is how the call ended, if it went out.
	Outcome Outcome
}

// Do decides about a call and runs send if it may go out. The order is: kill-switch, rules,
// quota, approval, kill-switch again, audit, send.
//
// If ctx ends, a waiting call stops waiting. A write that is on its way is not cut off,
// because its outcome would be in doubt.
func (e *Engine) Do(ctx context.Context, c Call, send func(context.Context, Dispatch) Outcome) Result {
	r := &run{Engine: e, call: c, client: ctx, id: contracts.NewAuditID(), op: (*policy.Connector)(nil).Operation(c.Tool)}
	ctx = context.WithoutCancel(ctx) // accounting goes on when the agent hangs up
	if err := r.admit(ctx); err != nil {
		return Result{AuditID: r.id, Deny: r.stop(ctx, err)}
	}
	return Result{AuditID: r.id, Outcome: r.send(ctx, send)}
}

// run is one call on its way through the engine.
type run struct {
	*Engine
	call   Call
	client context.Context
	// id names the call. Its first event has the same ID.
	id       contracts.AuditID
	recorded bool

	// connector and op come from the policy, so they can change while the call waits.
	connector *policy.Connector
	op        policy.Operation

	attrs    policy.Attributes
	argsHash string
	redacted json.RawMessage
	decision policy.Decision
	version  int64

	// res is nil if the call is not tracked.
	res *Reserved
	// own is true if this call made res, instead of joining an earlier one.
	own bool
	// human is the person whose taint counts, if any.
	human  string
	sentAt *time.Time
	// shadowed is what would have stopped the call if the agent's rules were enforced.
	shadowed contracts.DenyStatus
}

// denyError stops a call because of the policy.
type denyError struct{ policy.Decision }

func (denyError) Error() string { return "denied by policy" }

// approvalError stops a call because nobody has approved it.
type approvalError struct{ contracts.Approval }

func (e approvalError) Error() string { return fmt.Sprintf("approval %s is not granted", e.ID) }

func (r *run) write() bool { return r.op.ActionClass != policy.ActionRead }

func (r *run) shadow() bool { return r.decision.Mode == contracts.ModeShadow }

func (r *run) needsApproval() bool {
	return r.decision.Effect == contracts.EffectRequireApproval && !r.shadow()
}

// admit returns nil once the call may go out.
func (r *run) admit(ctx context.Context) error {
	var err error
	if r.redacted, err = audit.Redact(r.call.Args); err != nil {
		return err
	}
	if r.argsHash, err = hashArgs(r.call.Args); err != nil {
		return err
	}

	hold, cancel := context.WithTimeout(r.client, r.Hold)
	defer cancel()
	for {
		if err := r.evaluate(ctx); err != nil {
			return err
		}
		if err := r.reserve(ctx); err != nil {
			return err
		}
		if r.res == nil || r.res.Approval == nil {
			break
		}
		if r.res.Approval.State == contracts.ApprovalApproved {
			if err := r.checkPermit(ctx); err != nil {
				return err
			}
			break
		}
		if err := r.await(ctx, hold); err != nil {
			return err
		}
		// Approved. The rules may have changed in the meantime, so start over.
	}
	return r.markSent(ctx)
}

// evaluate checks the kill-switches and the rules.
func (r *run) evaluate(ctx context.Context) error {
	a := r.call.Agent
	if err := r.Revocations.Check(a.Tenant, a.Agent, a.ID); err != nil {
		return err
	}
	p, err := r.Policy(a.Tenant)
	if err != nil {
		return err
	}
	var groups []string
	if a.Human != nil {
		groups = a.Human.Groups
	}
	r.human = ""
	if a.Human != nil && p.CallerMode(a.Agent) == contracts.CallerSharedBot {
		r.human = a.Human.Sub
	}
	r.version = p.Version()
	if why := r.call.Unclear; why != "" { // also in shadow mode: nobody knows what to send
		r.decision = policy.Decision{Mode: contracts.ModeEnforce, Status: contracts.StatusInvalidArguments, Retryable: true, Violations: []contracts.Violation{{Message: why}}}
		return denyError{r.decision}
	}
	r.connector = p.Connector(r.call.Connector)
	r.op = r.connector.Operation(r.call.Tool)
	r.attrs = r.op.Attributes(r.call.Args)
	r.decision = p.Evaluate(a.Agent, policy.Call{
		Connector: r.call.Connector, Tool: r.call.Tool, Args: r.call.Args, Attributes: r.attrs,
		Groups: groups, Trigger: a.Trigger, Tainted: r.tainted(ctx),
	})
	if r.decision.Status != "" {
		if !r.shadow() {
			return denyError{r.decision}
		}
		r.shadowed = r.decision.Status
	}
	return r.checkDefinition()
}

// checkDefinition stops a tool that nobody has approved, or that has changed since. That is
// about the upstream and not about the agent's rules, so shadow mode does not matter.
func (r *run) checkDefinition() error {
	refuse := func(msg string) error {
		r.decision = policy.Decision{Mode: contracts.ModeEnforce, Status: contracts.StatusPolicyDenied, Violations: []contracts.Violation{{Message: msg}}}
		return denyError{r.decision}
	}
	approved := r.connector.ApprovedSHA256(r.call.Tool)
	if approved == "" {
		return refuse("the tool is not approved for this connector")
	}
	offered, err := r.call.Definition(r.client, r.connector)
	switch {
	case err != nil:
		return err
	case offered == "":
		return refuse("the connector does not offer this tool at the moment")
	case offered != approved:
		return refuse("the tool has changed since it was approved; an operator must approve it again")
	}
	return nil
}

// reserve sets budget aside and opens a request for approval, as the decision asks. A plain
// read needs neither. On an error, res still holds what an earlier round has reserved.
func (r *run) reserve(ctx context.Context) error {
	if !r.write() && len(r.decision.Quotas) == 0 && !r.needsApproval() {
		r.res = nil
		return nil
	}
	a := r.call.Agent
	req := ReserveRequest{
		ID: contracts.NewReservationID(), AuditID: r.id, Tenant: a.Tenant, Agent: a.Agent, Token: a.ID,
		Connector: r.call.Connector, Tool: r.call.Tool, ArgsSHA256: r.argsHash,
		Write: r.write(), RetrySafe: r.connector.Profile.RetrySafe(r.call.Tool),
		Quotas: r.decision.Quotas, Amount: r.attrs.AmountCents, Hold: sendWindow,
	}
	if r.needsApproval() {
		req.Approval, req.Hold = contracts.NewApprovalID(), r.ApprovalTTL
	}
	got, err := r.Bus.Reserve(ctx, req)
	if full, ok := errors.AsType[*QuotaError](err); ok && r.shadow() {
		r.shadowed, r.decision.RuleIDs = contracts.StatusQuotaExceeded, full.RuleIDs
		r.decision.Quotas, req.Quotas = nil, nil
		got, err = r.Bus.Reserve(ctx, req)
	}
	if r.untracked(err) {
		r.res = nil
		return nil
	}
	if err != nil {
		return err
	}
	r.own = got.ID == req.ID || r.own && r.res.ID == got.ID
	r.res = &got
	return nil
}

// untracked reports whether a call may go on although Redis refused to track it.
func (r *run) untracked(err error) bool {
	if c, ok := errors.AsType[*ConflictError](err); ok && r.shadow() {
		r.shadowed = c.status()
		return true
	}
	if !unavailable(err) || r.write() || r.needsApproval() {
		return false
	}
	for _, q := range r.decision.Quotas {
		if q.MaxCents != nil {
			return false
		}
	}
	r.Log.Warn("degraded_rate_limit_untracked", r.logAttrs(err)...)
	return true
}

// await holds the call until a person approves it.
func (r *run) await(ctx, hold context.Context) error {
	// The console learns about the request from this event. A call that joins an earlier
	// one repeats it, in case the first runtime stopped before sending it.
	if !r.record(ctx, "", contracts.StateReserved, r.res.Approval) {
		return ErrAuditUnavailable
	}
	if !r.holdSlot(1) {
		return approvalError{*r.res.Approval}
	}
	defer r.holdSlot(-1)
	if r.call.OnWait != nil {
		r.call.OnWait()
	}
	id := r.res.Approval.ID
	a, _, err := r.Bus.AwaitApproval(hold, r.call.Agent.Tenant, id)
	if err != nil {
		if hold.Err() != nil {
			return approvalError{*r.res.Approval}
		}
		return err
	}
	switch a.State {
	case contracts.ApprovalApproved:
		return nil
	case contracts.ApprovalDenied:
		return &DeniedError{Approval: a}
	}
	// A kill-switch also ends the request.
	if err := r.Revocations.Check(r.call.Agent.Tenant, r.call.Agent.Agent, r.call.Agent.ID); err != nil {
		return err
	}
	a.ID, a.State = id, contracts.ApprovalExpired
	return approvalError{a}
}

// holdSlot takes (1) or gives back (-1) one of the tenant's places for waiting calls. It
// reports false if there is none left.
func (r *run) holdSlot(n int) bool {
	r.countMu.Lock()
	defer r.countMu.Unlock()
	if r.held == nil {
		r.held = map[contracts.TenantID]int{}
	}
	tenant := r.call.Agent.Tenant
	if n > 0 && r.held[tenant] >= r.MaxHeld {
		return false
	}
	if r.held[tenant] += n; r.held[tenant] == 0 {
		delete(r.held, tenant)
	}
	return true
}

func (r *run) checkPermit(ctx context.Context) error {
	a := r.call.Agent
	_, permit, err := r.Bus.Approval(ctx, a.Tenant, r.res.Approval.ID)
	if err != nil {
		return err
	}
	return auth.VerifyPermit(r.PermitKey, permit, auth.Permit{
		Tenant: a.Tenant, Approval: r.res.Approval.ID, Reservation: r.res.ID, Agent: a.Agent,
		Connector: r.call.Connector, Tool: r.call.Tool, ArgsSHA256: r.argsHash,
	}, r.Now())
}

// markSent makes the final checks in Redis and records that the call goes out now.
func (r *run) markSent(ctx context.Context) error {
	if err := r.client.Err(); err != nil {
		return err // nobody waits for the result
	}
	if r.res != nil {
		a := r.call.Agent
		err := r.Bus.Send(ctx, SendRequest{ID: r.res.ID, Tenant: a.Tenant, Agent: a.Agent, Token: a.ID, Timeout: r.CallTimeout + settleMargin})
		if r.untracked(err) {
			r.res = nil
		} else if err != nil {
			return err
		} else {
			r.sentAt = new(r.Now())
		}
	}
	if !r.record(ctx, r.shadowed, r.unsettled(), r.consumed()) && r.write() {
		return ErrAuditUnavailable
	}
	return nil
}

// unsettled is the state of the reservation before the call ends. A retry starts in doubt.
func (r *run) unsettled() contracts.ReservationState {
	if r.res != nil && r.res.Retry {
		return contracts.StateInDoubt
	}
	return contracts.StateReserved
}

func (r *run) consumed() *contracts.Approval {
	if r.res == nil || r.res.Approval == nil {
		return nil
	}
	a := *r.res.Approval
	a.State = contracts.ApprovalConsumed
	return &a
}

// send runs the call and settles it, also if send panics.
func (r *run) send(ctx context.Context, send func(context.Context, Dispatch) Outcome) (outcome Outcome) {
	if r.op.Untrusted {
		r.markTaint(ctx)
	}
	defer func() { r.settle(ctx, outcome) }()
	callCtx := r.client
	if r.write() {
		callCtx = ctx
	}
	callCtx, cancel := context.WithTimeout(callCtx, r.CallTimeout)
	defer cancel()
	d := Dispatch{Connector: r.connector}
	if r.res != nil {
		d.IdempotencyKey = IdempotencyKey(r.res.ID)
	}
	return send(callCtx, d)
}

func (r *run) settle(ctx context.Context, outcome Outcome) {
	if r.res == nil {
		return
	}
	want := outcome.state()
	state, err := r.Bus.Settle(ctx, r.call.Agent.Tenant, r.res.ID, want)
	if err != nil {
		r.Log.Error("settle_failed", r.logAttrs(err)...)
		// A sweep will put it in doubt in Redis. A confirmed call stays confirmed.
		if state = contracts.StateInDoubt; outcome == OutcomeDone {
			state = contracts.StateCommitted
		}
	}
	r.record(ctx, r.shadowed, state, r.consumed())
}

// stop gives back what the call holds, records why it did not go out and tells the agent.
func (r *run) stop(ctx context.Context, err error) *contracts.GracefulDenyPayload {
	p := explain(err)
	p.AuditID = r.id
	if c, ok := errors.AsType[*ConflictError](err); ok {
		p.AuditID = c.AuditID
	}
	if p.Status == contracts.StatusInternalError {
		r.Log.Error("call_failed", r.logAttrs(err)...)
	}
	if p.Status == contracts.StatusPendingApproval {
		return p // recorded when it started to wait
	}
	state, approval := r.release(ctx)
	r.decision.Effect = contracts.EffectDeny
	if full, ok := errors.AsType[*QuotaError](err); ok {
		r.decision.RuleIDs = full.RuleIDs
	}
	r.record(ctx, p.Status, state, approval)
	return p
}

// release gives back what the call holds and returns the state of its reservation. It leaves
// alone what another call made or has sent in the meantime.
func (r *run) release(ctx context.Context) (contracts.ReservationState, *contracts.Approval) {
	if r.res == nil || !r.own && r.sentAt == nil {
		return r.unsettled(), nil
	}
	var state contracts.ReservationState
	var err error
	if r.sentAt != nil {
		state, err = r.Bus.Settle(ctx, r.call.Agent.Tenant, r.res.ID, contracts.StateReleased)
	} else {
		state, err = r.Bus.Cancel(ctx, r.call.Agent.Tenant, r.res.ID)
	}
	if err != nil {
		r.Log.Error("release_failed", r.logAttrs(err)...) // a sweep will do it
		return r.unsettled(), nil
	}
	if state != contracts.StateReleased || r.res.Approval == nil {
		return state, nil
	}
	return state, &contracts.Approval{ID: r.res.Approval.ID, State: contracts.ApprovalExpired, ExpiresAt: r.res.Approval.ExpiresAt}
}

// record queues an audit event, and reports whether that worked.
func (r *run) record(ctx context.Context, status contracts.DenyStatus, state contracts.ReservationState, approval *contracts.Approval) bool {
	a := r.call.Agent
	ev := contracts.AuditEvent{
		ID: r.id, TenantID: a.Tenant, AgentID: a.Agent, Trigger: a.Trigger, Connector: r.call.Connector, Tool: r.call.Tool,
		ArgsSHA256: r.argsHash, RedactedArgs: r.redacted, Decision: r.decision.Effect, Mode: r.decision.Mode, DenyStatus: status,
		RuleIDs: r.decision.RuleIDs, PolicyVersion: r.version, OccurredAt: r.Now().UTC(), Approval: approval,
	}
	if a.Human != nil {
		ev.HumanSub = a.Human.Sub
	}
	if r.res != nil {
		ev.Reservation = &contracts.Reservation{
			ID: r.res.ID, AuditID: r.res.AuditID, Write: r.write(), State: state,
			Amount: r.attrs.AmountCents, Currency: r.attrs.Currency, Quotas: map[string]int64{}, SentAt: r.sentAt,
		}
		for _, q := range r.decision.Quotas {
			key := "org:" + q.ID
			if q.Scope == contracts.QuotaScopeAgent {
				key = "agent:" + q.ID
			}
			ev.Reservation.Quotas[key] = q.WindowSeconds
		}
	}
	if r.recorded {
		ev.ID = contracts.NewAuditID()
	}
	r.recorded = true
	if err := r.Bus.AppendAudit(ctx, ev); err != nil {
		// shortcut: no fallback in-memory ring buffer yet, revisit if dropped events matter.
		r.countMu.Lock()
		if r.dropped == nil {
			r.dropped = map[contracts.TenantID]int64{}
		}
		r.dropped[a.Tenant]++
		r.countMu.Unlock()
		r.Log.Error("audit_dropped", r.logAttrs(err)...)
		return false
	}
	return true
}

func (r *run) logAttrs(err error) []any {
	a := r.call.Agent
	return []any{"tenant", a.Tenant.String(), "agent", a.Agent.String(), "connector", r.call.Connector, "tool", r.call.Tool, "audit_id", r.id.String(), "error", err}
}

func hashArgs(args map[string]any) (string, error) {
	if args == nil {
		args = map[string]any{}
	}
	data, err := json.Marshal(args) // sorts the keys
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

func unavailable(err error) bool {
	return errors.Is(err, ErrCoordUnavailable) || errors.Is(err, ErrCoordUninitialized)
}
