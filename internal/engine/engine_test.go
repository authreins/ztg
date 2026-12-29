package engine

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/authreins/ztg/internal/auth"
	"github.com/authreins/ztg/internal/policy"
	"github.com/authreins/ztg/pkg/contracts"
)

// These tests use a fake Bus, to make it fail at every step. internal/bus/redis tests the
// engine with the real one.

var start = time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

const testPack = `version: 1
name: p
connector: c
rules:
  - {id: reads, category: access_surface, effect: ALLOW, tools: [read, limited, money, page]}
  - {id: writes, category: access_surface, effect: ALLOW, tools: [write, unlisted]}
  - {id: team, category: access_surface, effect: ALLOW, tools: [team], groups: [finance]}
  - {id: ask, category: hitl_escalation, effect: REQUIRE_APPROVAL, tools: [ask, askread]}
  - {id: tainted, category: context_taint, effect: DENY, tools: [write], when: tainted, reason: tainted}
  - {id: no-cron, category: context_taint, effect: DENY, tools: [team], when: 'trigger == "cron"', reason: no cron}
quotas:
  - {id: rate, tools: [limited, write], window: 1h, max_calls: 5}
  - {id: spend, tools: [money], window: 1h, max_cents: 500, currency: USD}
`

const testProfile = `version: 1
name: c
kind: openapi
idempotency: {strategy: header, name: Idempotency-Key, retry_safe: true}
operations:
  - {tool: read, method: GET, path: /r, action_class: read}
  - {tool: limited, method: GET, path: /l, action_class: read}
  - {tool: askread, method: GET, path: /a, action_class: read}
  - {tool: money, method: GET, path: /m, action_class: read, amount: {minor_units: amount}, currency: {value: USD}}
  - {tool: page, method: GET, path: /p, action_class: read, untrusted: true}
  - {tool: write, method: POST, path: /w, action_class: write}
  - {tool: ask, method: POST, path: /k, action_class: write}
  - {tool: team, method: POST, path: /t, action_class: write}
`

type fakeBus struct {
	mu     sync.Mutex
	steps  []string
	events []contracts.AuditEvent

	reserve                                        func(ReserveRequest) (Reserved, error)
	await                                          func(context.Context) (contracts.Approval, []byte, error)
	permit                                         []byte
	sendErr, settleErr, auditErr, taintErr, seeErr error
	tainted                                        bool
	settled                                        contracts.ReservationState // instead of what was asked
	cancelled                                      contracts.ReservationState
	sent                                           SendRequest
}

func (b *fakeBus) step(s string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.steps = append(b.steps, s); len(b.steps) > 100 {
		panic("the call never ends")
	}
}

func (b *fakeBus) Reserve(_ context.Context, r ReserveRequest) (Reserved, error) {
	b.step("reserve")
	if b.reserve != nil {
		return b.reserve(r)
	}
	return Reserved{ID: r.ID, AuditID: r.AuditID}, nil
}

func (b *fakeBus) Send(_ context.Context, r SendRequest) error {
	b.step("send")
	b.sent = r
	return b.sendErr
}

func (b *fakeBus) Cancel(context.Context, contracts.TenantID, contracts.ReservationID) (contracts.ReservationState, error) {
	b.step("cancel")
	if b.cancelled != 0 {
		return b.cancelled, b.settleErr
	}
	return contracts.StateReleased, b.settleErr
}

func (b *fakeBus) Settle(ctx context.Context, _ contracts.TenantID, _ contracts.ReservationID, to contracts.ReservationState) (contracts.ReservationState, error) {
	name, _ := to.MarshalText()
	b.step("settle " + string(name))
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	if b.settled != 0 {
		to = b.settled
	}
	return to, b.settleErr
}

func (b *fakeBus) Approval(_ context.Context, _ contracts.TenantID, id contracts.ApprovalID) (contracts.Approval, []byte, error) {
	return contracts.Approval{ID: id, State: contracts.ApprovalApproved}, b.permit, nil
}

func (b *fakeBus) AwaitApproval(ctx context.Context, _ contracts.TenantID, id contracts.ApprovalID) (contracts.Approval, []byte, error) {
	b.step("await")
	a, permit, err := b.await(ctx)
	a.ID = id
	return a, permit, err
}

func (b *fakeBus) Taint(_ context.Context, _ contracts.TenantID, _ contracts.AgentID, human string) error {
	b.step(strings.TrimSpace("taint " + human))
	return b.taintErr
}

func (b *fakeBus) Tainted(context.Context, contracts.TenantID, contracts.AgentID, string) (bool, error) {
	return b.tainted, b.seeErr
}

func (b *fakeBus) AppendAudit(_ context.Context, e contracts.AuditEvent) error {
	b.step("audit")
	b.mu.Lock()
	defer b.mu.Unlock()
	b.events = append(b.events, e)
	return b.auditErr
}

type fixture struct {
	*testing.T
	*Engine
	bus   *fakeBus
	agent auth.Delegation
	// profile is the connector's in the next policy that is published.
	profile string
	// offered is what the upstream says about its tools.
	offered func(tool string) (string, error)
	keys    auth.Keys
	holder  *policy.Holder
	log     bytes.Buffer
	clock   time.Time
}

func setup(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{T: t, bus: &fakeBus{}, clock: start, profile: testProfile, offered: func(string) (string, error) { return "sha", nil }}
	f.agent = auth.Delegation{ID: contracts.NewTokenID(), Tenant: contracts.NewTenantID(), Agent: contracts.NewAgentID(), Trigger: contracts.TriggerInteractive}
	var err error
	if f.keys, err = auth.DeriveKeys(bytes.Repeat([]byte{7}, 32)); err != nil {
		t.Fatal(err)
	}
	f.holder = policy.NewHolder(f.agent.Tenant, f.keys.Policy.Public().Key())
	f.publish(1, testPack, contracts.ModeEnforce, contracts.CallerSharedBot)
	f.Engine = &Engine{
		Bus: f.bus, Policy: func(contracts.TenantID) (*policy.Compiled, error) { return f.holder.Current(f.clock) },
		Revocations: NewRevocations(), PermitKey: f.keys.HITL.Public(), Log: slog.New(slog.NewTextHandler(&f.log, nil)),
		Now: func() time.Time { return f.clock }, Hold: 50 * time.Millisecond, ApprovalTTL: DefaultApprovalTTL, CallTimeout: time.Minute, MaxHeld: 1,
	}
	f.Revocations.Load(f.agent.Tenant, nil)
	return f
}

func (f *fixture) publish(version int64, pack string, mode contracts.Mode, caller contracts.CallerMode) {
	f.Helper()
	doc, err := policy.ParsePack([]byte(pack))
	if err != nil {
		f.Fatal(err)
	}
	c := contracts.Connector{Slug: "c", Kind: contracts.ConnectorOpenAPI, BaseURL: "https://c.example", Secret: contracts.SecretRef{Provider: contracts.SecretSandbox}, Profile: f.profile}
	for _, tool := range []string{"read", "limited", "askread", "money", "page", "write", "ask", "team", "unlisted"} {
		c.Tools = append(c.Tools, contracts.ApprovedTool{Name: tool, SHA256: "sha"})
	}
	b, err := policy.Build(policy.Source{TenantID: f.agent.Tenant, TenantSlug: "acme", Version: version, IssuedAt: start, Lease: time.Hour, Connectors: []contracts.Connector{c}, Agents: []policy.AgentSource{
		{ID: f.agent.Agent, Slug: "a", CallerMode: caller, Mode: mode, Packs: []*policy.Document{doc}},
	}})
	if err != nil {
		f.Fatal(err)
	}
	s, err := policy.Sign(f.keys.Policy.Private(), b)
	if err != nil {
		f.Fatal(err)
	}
	if err := f.holder.Accept(s); err != nil {
		f.Fatal(err)
	}
}

func (f *fixture) call(tool string) Call {
	return Call{Agent: f.agent, Connector: "c", Tool: tool, Args: map[string]any{"amount": int64(100)}, Definition: func(context.Context, *policy.Connector) (string, error) {
		return f.offered(tool)
	}}
}

// do makes a call whose upstream answers with outcome.
func (f *fixture) do(tool string, outcome Outcome) Result {
	f.Helper()
	return f.Do(f.Context(), f.call(tool), func(context.Context, Dispatch) Outcome { f.bus.step("call"); return outcome })
}

func (f *fixture) want(r Result, status contracts.DenyStatus, steps ...string) {
	f.Helper()
	var got contracts.DenyStatus
	if r.Deny != nil {
		got = r.Deny.Status
		if len(r.Deny.Violations) == 0 || r.Deny.Violations[0].Message == "" || r.Deny.AuditID.IsZero() {
			f.Errorf("the agent is not told why: %+v", r.Deny)
		}
	}
	if got != status {
		f.Errorf("status = %q, want %q", got, status)
	}
	if !slices.Equal(f.bus.steps, steps) {
		f.Errorf("steps = %q, want %q", f.bus.steps, steps)
	}
	f.bus.steps = nil
}

func (f *fixture) last() contracts.AuditEvent {
	f.Helper()
	if len(f.bus.events) == 0 {
		f.Fatal("nothing was audited")
	}
	return f.bus.events[len(f.bus.events)-1]
}

func fail[T any](err error) func(ReserveRequest) (T, error) {
	return func(ReserveRequest) (T, error) { var zero T; return zero, err }
}

func TestOrderOfChecks(t *testing.T) {
	f := setup(t)
	f.want(f.do("write", OutcomeDone), "", "reserve", "send", "audit", "call", "settle COMMITTED", "audit")
	f.want(f.do("read", OutcomeDone), "", "audit", "call")
	f.want(f.do("limited", OutcomeDone), "", "reserve", "send", "audit", "call", "settle COMMITTED", "audit")
	// A denied call never touches a quota.
	f.want(f.do("other", OutcomeDone), contracts.StatusPolicyDenied, "audit")
	// Without a profile entry it is a write that taints.
	f.want(f.do("unlisted", OutcomeDone), "", "reserve", "send", "audit", "taint", "call", "settle COMMITTED", "audit")
}

func TestOutcomes(t *testing.T) {
	for outcome, want := range map[Outcome]string{OutcomeDone: "COMMITTED", OutcomeRejected: "RELEASED", OutcomeNotSent: "RELEASED", OutcomeUnknown: "IN_DOUBT", 99: "IN_DOUBT"} {
		f := setup(t)
		r := f.do("write", outcome)
		f.want(r, "", "reserve", "send", "audit", "call", "settle "+want, "audit")
		state, _ := f.last().Reservation.State.MarshalText()
		if r.Outcome != outcome || string(state) != want {
			t.Errorf("outcome %d: result %d, audited %s, want %s", outcome, r.Outcome, state, want)
		}
	}
	for status, want := range map[int]Outcome{
		200: OutcomeDone, 201: OutcomeDone, 299: OutcomeDone, 400: OutcomeRejected, 401: OutcomeRejected, 403: OutcomeRejected, 404: OutcomeRejected,
		422: OutcomeRejected, 429: OutcomeRejected, 0: OutcomeUnknown, 100: OutcomeUnknown, 199: OutcomeUnknown, 300: OutcomeUnknown, 302: OutcomeUnknown,
		402: OutcomeUnknown, 408: OutcomeUnknown, 409: OutcomeUnknown, 418: OutcomeUnknown, 500: OutcomeUnknown, 502: OutcomeUnknown, 503: OutcomeUnknown, 504: OutcomeUnknown,
	} {
		if got := HTTPOutcome(status); got != want {
			t.Errorf("HTTPOutcome(%d) = %d, want %d", status, got, want)
		}
	}
	for _, tt := range []struct {
		code    int64
		isError bool
		want    Outcome
	}{
		{0, false, OutcomeDone}, {0, true, OutcomeUnknown}, {-32600, false, OutcomeRejected}, {-32601, false, OutcomeRejected}, {-32602, true, OutcomeRejected},
		{-32603, false, OutcomeUnknown}, {-32000, false, OutcomeUnknown}, {-32700, false, OutcomeUnknown}, {1, false, OutcomeUnknown},
	} {
		if got := RPCOutcome(tt.code, tt.isError); got != tt.want {
			t.Errorf("RPCOutcome(%d, %t) = %d, want %d", tt.code, tt.isError, got, tt.want)
		}
	}
}

func TestPanicIsInDoubt(t *testing.T) {
	f := setup(t)
	func() {
		defer func() {
			if recover() == nil {
				t.Error("the panic was swallowed")
			}
		}()
		f.Do(t.Context(), f.call("write"), func(context.Context, Dispatch) Outcome { panic("boom") })
	}()
	f.want(Result{}, "", "reserve", "send", "audit", "settle IN_DOUBT", "audit")
}

func TestKillSwitchInMemory(t *testing.T) {
	f := setup(t)
	version := int64(0)
	set := func(target Target, on bool) {
		t.Helper()
		version++
		if err := f.Revocations.Apply(f.agent.Tenant, KillSwitch{target, on}, version); err != nil {
			t.Fatal(err)
		}
	}
	set(TargetAgent(contracts.NewAgentID()), true)
	set(TargetToken(f.agent.Agent, contracts.NewTokenID()), true)
	f.want(f.do("read", OutcomeDone), "", "audit", "call")
	for _, target := range []Target{TargetTenant(), TargetAgent(f.agent.Agent), TargetToken(f.agent.Agent, f.agent.ID)} {
		set(target, true)
		f.want(f.do("read", OutcomeDone), contracts.StatusAgentRevoked, "audit")
		// Changes can come late or twice.
		if err := f.Revocations.Apply(f.agent.Tenant, KillSwitch{target, false}, version-1); err != nil {
			t.Fatal(err)
		}
		key, _ := target.Key()
		f.Revocations.Load(f.agent.Tenant, map[string]Switch{key: {On: false, Version: version}})
		f.want(f.do("read", OutcomeDone), contracts.StatusAgentRevoked, "audit")
		set(target, false)
		f.want(f.do("read", OutcomeDone), "", "audit", "call")
	}
	if err := f.Revocations.Apply(f.agent.Tenant, KillSwitch{On: true}, 99); err == nil {
		t.Error("a switch without a target was accepted")
	}

	// Without knowing the switches, nothing may run. A change alone does not load them.
	f.agent.Tenant = contracts.NewTenantID()
	if err := f.Revocations.Apply(f.agent.Tenant, KillSwitch{TargetTenant(), false}, 1); err != nil {
		t.Fatal(err)
	}
	f.want(f.do("read", OutcomeDone), contracts.StatusCoordUninitialized, "audit")
	f.Revocations.Load(f.agent.Tenant, map[string]Switch{"tenant": {On: true, Version: 5}})
	f.want(f.do("read", OutcomeDone), contracts.StatusAgentRevoked, "audit")
}

func TestPolicyLease(t *testing.T) {
	f := setup(t)
	f.bus.reserve = fail[Reserved](ErrCoordUnavailable)
	f.bus.seeErr = ErrCoordUnavailable
	f.clock = start.Add(time.Hour - 1)
	f.want(f.do("read", OutcomeDone), "", "audit", "call")
	f.clock = start.Add(time.Hour)
	f.want(f.do("read", OutcomeDone), contracts.StatusPolicyUnavailable, "audit")
	f.holder = policy.NewHolder(f.agent.Tenant, f.keys.Policy.Public().Key())
	f.want(f.do("read", OutcomeDone), contracts.StatusPolicyUnavailable, "audit")
}

// TestDegraded covers Redis being down, or up without its data.
func TestDegraded(t *testing.T) {
	for err, status := range map[error]contracts.DenyStatus{ErrCoordUnavailable: contracts.StatusCoordUnavailable, ErrCoordUninitialized: contracts.StatusCoordUninitialized} {
		t.Run(string(status), func(t *testing.T) {
			f := setup(t)
			f.bus.reserve = fail[Reserved](err)
			f.want(f.do("read", OutcomeDone), "", "audit", "call")
			f.want(f.do("limited", OutcomeDone), "", "reserve", "audit", "call")
			if !strings.Contains(f.log.String(), "degraded_rate_limit_untracked") {
				t.Errorf("not logged: %s", f.log.String())
			}
			for _, tool := range []string{"write", "money", "ask", "askread"} {
				f.want(f.do(tool, OutcomeDone), status, "reserve", "audit")
			}
			// It fails between reserving and sending.
			f.bus.reserve, f.bus.sendErr = nil, err
			f.want(f.do("limited", OutcomeDone), "", "reserve", "send", "audit", "call")
			f.want(f.do("write", OutcomeDone), status, "reserve", "send", "cancel", "audit")
			// The taint is unknown, so it counts.
			f.bus.seeErr = err
			f.want(f.do("write", OutcomeDone), contracts.StatusPolicyDenied, "audit")
		})
	}
}

func TestAuditQueueDown(t *testing.T) {
	f := setup(t)
	f.bus.auditErr = ErrCoordUnavailable
	f.want(f.do("write", OutcomeDone), contracts.StatusAuditUnavailable, "reserve", "send", "audit", "settle RELEASED", "audit")
	f.log.Reset()
	before := f.DroppedAudits(f.agent.Tenant)
	f.want(f.do("read", OutcomeDone), "", "audit", "call")
	if f.DroppedAudits(contracts.NewTenantID()) != 0 {
		t.Error("another tenant is told of it")
	}
	if f.DroppedAudits(f.agent.Tenant) != before+1 || !strings.Contains(f.log.String(), "level=ERROR msg=audit_dropped") {
		t.Errorf("dropped %d, log %s", f.DroppedAudits(f.agent.Tenant)-before, f.log.String())
	}
	f.want(f.do("other", OutcomeDone), contracts.StatusPolicyDenied, "audit")
	f.bus.reserve = held(contracts.ApprovalPending)
	f.want(f.do("ask", OutcomeDone), contracts.StatusAuditUnavailable, "reserve", "audit", "cancel", "audit")
}

// TestUnclear is about requests that ZTG cannot read for certain.
func TestUnclear(t *testing.T) {
	f := setup(t)
	unclear := func(tool string) Result {
		t.Helper()
		c := f.call(tool)
		c.Unclear, c.Args = "it is odd", map[string]any{"reason": "it is odd"}
		return f.Do(t.Context(), c, func(context.Context, Dispatch) Outcome { f.bus.step("call"); return OutcomeDone })
	}
	for _, mode := range []contracts.Mode{contracts.ModeEnforce, contracts.ModeShadow} {
		f.publish(int64(mode)+10, testPack, mode, contracts.CallerSharedBot)
		for _, tool := range []string{"read", "write", "ask", "none"} {
			r := unclear(tool)
			f.want(r, contracts.StatusInvalidArguments, "audit")
			e := f.last()
			if !r.Deny.RetryableWithModification || r.Deny.Violations[0].Message != "it is odd" || e.ID != r.AuditID || e.Tool != tool || e.DenyStatus != contracts.StatusInvalidArguments ||
				e.Decision != contracts.EffectDeny || e.Mode != contracts.ModeEnforce || e.Reservation != nil || e.PolicyVersion != int64(mode)+10 || !strings.Contains(string(e.RedactedArgs), "odd") {
				t.Errorf("%v %s = %+v, audited %+v", mode, tool, r.Deny, e)
			}
		}
	}
	f.Revocations.Load(f.agent.Tenant, map[string]Switch{"tenant": {On: true, Version: 1}})
	f.want(unclear("write"), contracts.StatusAgentRevoked, "audit")
}

func TestRefusals(t *testing.T) {
	earlier, audit := contracts.NewReservationID(), contracts.NewAuditID()
	conflict := func(running bool) error { return &ConflictError{Earlier: earlier, AuditID: audit, Running: running} }
	for name, tt := range map[string]struct {
		reserve, send error
		status        contracts.DenyStatus
	}{
		"quota":               {&QuotaError{RuleIDs: []string{"rate"}}, nil, contracts.StatusQuotaExceeded},
		"in doubt":            {conflict(false), nil, contracts.StatusInDoubtConflict},
		"running":             {conflict(true), nil, contracts.StatusCallInProgress},
		"revoked":             {ErrRevoked, nil, contracts.StatusAgentRevoked},
		"unknown":             {errors.New("secret detail"), nil, contracts.StatusInternalError},
		"revoked at send":     {nil, ErrRevoked, contracts.StatusAgentRevoked},
		"in doubt at send":    {nil, conflict(false), contracts.StatusInDoubtConflict},
		"sent already":        {nil, ErrNotReserved, contracts.StatusCallInProgress},
		"not approved":        {nil, ErrNotApproved, contracts.StatusApprovalExpired},
		"unavailable at send": {nil, ErrCoordUnavailable, contracts.StatusCoordUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			f := setup(t)
			steps := []string{"reserve", "audit"}
			if tt.reserve != nil {
				f.bus.reserve = fail[Reserved](tt.reserve)
			} else {
				steps = []string{"reserve", "send", "cancel", "audit"}
			}
			f.bus.sendErr = tt.send
			r := f.do("write", OutcomeDone)
			f.want(r, tt.status, steps...)
			d, e := r.Deny, f.last()
			if strings.Contains(d.Violations[0].Message, "secret") || d.RetryableWithModification {
				t.Errorf("answer = %+v", d)
			}
			if e.DenyStatus != tt.status || e.Decision != contracts.EffectDeny || e.ID != r.AuditID {
				t.Errorf("audited %+v", e)
			}
			if _, ok := errors.AsType[*ConflictError](errors.Join(tt.reserve, tt.send)); ok != (d.AuditID == audit && d.ReservationID == earlier) {
				t.Errorf("the agent is pointed to %s and %s", d.AuditID, d.ReservationID)
			}
			if tt.status == contracts.StatusQuotaExceeded && (d.Violations[0].RuleID != "rate" || !slices.Equal(e.RuleIDs, []string{"rate"})) {
				t.Errorf("full quota is not named: %+v, %+v", d, e)
			}
		})
	}
}

// TestReadsAreRefused makes sure that only an outage lets a read go on without its limit.
func TestReadsAreRefused(t *testing.T) {
	for err, status := range map[error]contracts.DenyStatus{
		&QuotaError{RuleIDs: []string{"rate"}}: contracts.StatusQuotaExceeded, ErrRevoked: contracts.StatusAgentRevoked, errors.New("odd"): contracts.StatusInternalError,
	} {
		f := setup(t)
		f.bus.reserve = fail[Reserved](err)
		f.want(f.do("limited", OutcomeDone), status, "reserve", "audit")
		f.bus.reserve, f.bus.sendErr = nil, err
		f.want(f.do("limited", OutcomeDone), status, "reserve", "send", "cancel", "audit")
	}
}

// held makes a new request for approval in the given state.
func held(state contracts.ApprovalState) func(ReserveRequest) (Reserved, error) {
	return func(r ReserveRequest) (Reserved, error) {
		return Reserved{ID: r.ID, AuditID: r.AuditID, Approval: &contracts.Approval{ID: r.Approval, State: state, ExpiresAt: start.Add(r.Hold)}}, nil
	}
}

func (f *fixture) sign(res contracts.ReservationID, approval contracts.ApprovalID, tool string) {
	f.Helper()
	hash, err := hashArgs(f.call(tool).Args)
	if err != nil {
		f.Fatal(err)
	}
	f.bus.permit, err = auth.SignPermit(f.keys.HITL, auth.Permit{
		Tenant: f.agent.Tenant, Approval: approval, Reservation: res, Agent: f.agent.Agent, Connector: "c", Tool: tool, ArgsSHA256: hash, ExpiresAt: start.Add(time.Minute),
	})
	if err != nil {
		f.Fatal(err)
	}
}

func TestApprovedInline(t *testing.T) {
	f := setup(t)
	state := contracts.ApprovalPending
	var first ReserveRequest
	f.bus.reserve = func(r ReserveRequest) (Reserved, error) {
		if r.Approval.IsZero() || r.Hold != DefaultApprovalTTL || !r.Write || !r.RetrySafe {
			t.Errorf("request = %+v", r)
		}
		if first.ID.IsZero() {
			first = r
		}
		r.ID, r.AuditID, r.Approval = first.ID, first.AuditID, first.Approval // later rounds join
		return held(state)(r)
	}
	f.bus.await = func(context.Context) (contracts.Approval, []byte, error) {
		state = contracts.ApprovalApproved
		f.sign(first.ID, first.Approval, "ask")
		return contracts.Approval{State: state}, nil, nil
	}
	var key string
	r := f.Do(t.Context(), f.call("ask"), func(_ context.Context, d Dispatch) Outcome { key = d.IdempotencyKey; return OutcomeDone })
	f.want(r, "", "reserve", "audit", "await", "reserve", "send", "audit", "settle COMMITTED", "audit")
	if key != IdempotencyKey(first.ID) {
		t.Errorf("key = %q", key)
	}
	var states []contracts.ApprovalState
	ids := map[contracts.AuditID]bool{}
	for _, e := range f.bus.events {
		states = append(states, e.Approval.State)
		ids[e.ID] = true
		if e.Decision != contracts.EffectRequireApproval || e.Reservation.AuditID != r.AuditID || (e.Reservation.SentAt != nil) != (len(states) > 1) {
			t.Errorf("event = %+v, %+v", e, e.Reservation)
		}
	}
	if !slices.Equal(states, []contracts.ApprovalState{contracts.ApprovalPending, contracts.ApprovalConsumed, contracts.ApprovalConsumed}) || len(ids) != 3 || !ids[r.AuditID] {
		t.Errorf("approval states %v, event IDs %v", states, ids)
	}
}

func TestApprovalNotGiven(t *testing.T) {
	for name, tt := range map[string]struct {
		state  contracts.ApprovalState
		err    error
		kill   bool
		status contracts.DenyStatus
	}{
		"denied":      {contracts.ApprovalDenied, nil, false, contracts.StatusApprovalDenied},
		"expired":     {contracts.ApprovalExpired, nil, false, contracts.StatusApprovalExpired},
		"consumed":    {contracts.ApprovalConsumed, nil, false, contracts.StatusApprovalExpired},
		"kill-switch": {contracts.ApprovalExpired, nil, true, contracts.StatusAgentRevoked},
		"Redis down":  {0, ErrCoordUnavailable, false, contracts.StatusCoordUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			f := setup(t)
			f.bus.reserve = held(contracts.ApprovalPending)
			f.bus.await = func(context.Context) (contracts.Approval, []byte, error) {
				if tt.kill {
					if err := f.Revocations.Apply(f.agent.Tenant, KillSwitch{TargetTenant(), true}, 1); err != nil {
						t.Error(err)
					}
				}
				return contracts.Approval{State: tt.state}, nil, tt.err
			}
			r := f.do("ask", OutcomeDone)
			f.want(r, tt.status, "reserve", "audit", "await", "cancel", "audit")
			if e := f.last(); e.Approval == nil || e.Approval.State != contracts.ApprovalExpired || e.Reservation.State != contracts.StateReleased {
				t.Errorf("audited %+v", e)
			}
		})
	}
}

// TestApprovalStaysOpen covers a hold that ends, by time or because the agent hangs up.
func TestApprovalStaysOpen(t *testing.T) {
	for _, tool := range []string{"ask", "askread"} {
		for _, hangUp := range []bool{false, true} {
			f := setup(t)
			f.bus.reserve = held(contracts.ApprovalPending)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			f.bus.await = func(ctx context.Context) (contracts.Approval, []byte, error) {
				if hangUp {
					cancel()
				}
				<-ctx.Done()
				return contracts.Approval{}, nil, ctx.Err()
			}
			r := f.Do(ctx, f.call(tool), nil)
			f.want(r, contracts.StatusPendingApproval, "reserve", "audit", "await")
			if d := r.Deny; d.ApprovalID.IsZero() || !d.ExpiresAt.Equal(start.Add(DefaultApprovalTTL)) || d.RetryAfter != 15 || d.AuditID != f.last().ID {
				t.Errorf("answer = %+v", d)
			}
		}
	}
}

func TestPolicyChangesDuringApproval(t *testing.T) {
	f := setup(t)
	f.bus.reserve = held(contracts.ApprovalPending)
	f.bus.await = func(context.Context) (contracts.Approval, []byte, error) {
		f.publish(2, strings.Replace(testPack, "tools: [ask, askread]", "tools: [askread]", 1), contracts.ModeEnforce, contracts.CallerSharedBot)
		return contracts.Approval{State: contracts.ApprovalApproved}, nil, nil
	}
	f.want(f.do("ask", OutcomeDone), contracts.StatusPolicyDenied, "reserve", "audit", "await", "cancel", "audit")

	// So does the scope of a taint.
	f = setup(t)
	f.agent.Human = &auth.Human{Sub: "ana"}
	f.bus.reserve = held(contracts.ApprovalPending)
	f.bus.await = func(context.Context) (contracts.Approval, []byte, error) {
		f.profile = "" // so the answer is untrusted
		f.publish(2, strings.Replace(testPack, "tools: [write, unlisted]", "tools: [write, unlisted, ask]", 1), contracts.ModeShadow, contracts.CallerSingleOwner)
		f.bus.reserve = nil
		return contracts.Approval{State: contracts.ApprovalApproved}, nil, nil
	}
	f.want(f.do("ask", OutcomeDone), "", "reserve", "audit", "await", "reserve", "send", "audit", "taint", "call", "settle COMMITTED", "audit")

	// A quota that is full by then stops it too, and the first reservation is given back.
	f = setup(t)
	rounds := 0
	f.bus.reserve = func(r ReserveRequest) (Reserved, error) {
		if rounds++; rounds == 2 {
			return Reserved{}, &QuotaError{RuleIDs: []string{"new"}}
		}
		return held(contracts.ApprovalPending)(r)
	}
	f.bus.await = func(context.Context) (contracts.Approval, []byte, error) {
		return contracts.Approval{State: contracts.ApprovalApproved}, nil, nil
	}
	f.want(f.do("ask", OutcomeDone), contracts.StatusQuotaExceeded, "reserve", "audit", "await", "reserve", "cancel", "audit")
}

func TestPermitIsVerified(t *testing.T) {
	for name, edit := range map[string]func(f *fixture, r Reserved){
		"none":      func(*fixture, Reserved) {},
		"forged":    func(f *fixture, _ Reserved) { f.bus.permit = []byte(`{"payload":"e30=","signature":""}`) },
		"other":     func(f *fixture, r Reserved) { f.sign(r.ID, contracts.NewApprovalID(), "ask") },
		"wrong key": func(f *fixture, r Reserved) { f.PermitKey = f.keys.JWT.Public(); f.sign(r.ID, r.Approval.ID, "ask") },
		"too old":   func(f *fixture, r Reserved) { f.sign(r.ID, r.Approval.ID, "ask"); f.clock = start.Add(time.Minute) },
	} {
		t.Run(name, func(t *testing.T) {
			f := setup(t)
			f.bus.reserve = func(r ReserveRequest) (Reserved, error) {
				got, err := held(contracts.ApprovalApproved)(r)
				edit(f, got)
				return got, err
			}
			f.want(f.do("ask", OutcomeDone), contracts.StatusApprovalExpired, "reserve", "cancel", "audit")
		})
	}
}

// TestJoinedRequestIsLeftAlone stops a call that only joined another one's request.
func TestJoinedRequestIsLeftAlone(t *testing.T) {
	f := setup(t)
	f.bus.reserve = func(r ReserveRequest) (Reserved, error) {
		r.ID = contracts.NewReservationID()
		return held(contracts.ApprovalPending)(r)
	}
	f.bus.auditErr = ErrCoordUnavailable
	f.want(f.do("ask", OutcomeDone), contracts.StatusAuditUnavailable, "reserve", "audit", "audit")

	// After the wait, a call gives back its own reservation, but not one it only joined.
	for _, joined := range []bool{false, true} {
		f = setup(t)
		f.bus.sendErr = ErrCoordUnavailable
		var first *Reserved
		f.bus.reserve = func(r ReserveRequest) (Reserved, error) {
			if first == nil {
				got, err := held(contracts.ApprovalPending)(r)
				first = &got
				return got, err
			}
			if !joined {
				r.ID, r.Approval = first.ID, first.Approval.ID
			} else {
				r.ID = contracts.NewReservationID()
			}
			f.sign(r.ID, r.Approval, "ask")
			return held(contracts.ApprovalApproved)(r)
		}
		f.bus.await = func(context.Context) (contracts.Approval, []byte, error) {
			return contracts.Approval{State: contracts.ApprovalApproved}, nil, nil
		}
		steps := []string{"reserve", "audit", "await", "reserve", "send", "cancel", "audit"}
		if joined {
			steps = slices.Delete(steps, 5, 6)
		}
		f.want(f.do("ask", OutcomeDone), contracts.StatusCoordUnavailable, steps...)
	}

	// Another runtime has sent the call that this one made.
	f = setup(t)
	f.bus.sendErr, f.bus.cancelled = ErrNotReserved, contracts.StateReserved
	f.bus.reserve = func(r ReserveRequest) (Reserved, error) {
		got, err := held(contracts.ApprovalApproved)(r)
		f.sign(got.ID, got.Approval.ID, "ask")
		return got, err
	}
	f.want(f.do("ask", OutcomeDone), contracts.StatusCallInProgress, "reserve", "send", "cancel", "audit")
	if e := f.last(); e.Approval != nil || e.Reservation.State != contracts.StateReserved {
		t.Errorf("audited %+v, %+v; want nothing about the approval", e, e.Reservation)
	}
}

func TestShadowMode(t *testing.T) {
	f := setup(t)
	f.publish(2, testPack, contracts.ModeShadow, contracts.CallerAutonomous)
	all := []string{"reserve", "send", "audit", "call", "settle COMMITTED", "audit"}
	check := func(tool string, status contracts.DenyStatus, effect contracts.Effect, steps ...string) {
		t.Helper()
		f.want(f.do(tool, OutcomeDone), "", steps...)
		if e := f.last(); e.Mode != contracts.ModeShadow || e.DenyStatus != status || e.Decision != effect || e.Approval != nil {
			t.Errorf("%s: audited %+v, want %q", tool, e, status)
		}
	}
	check("write", "", contracts.EffectAllow, all...)
	check("ask", "", contracts.EffectRequireApproval, all...)
	f.bus.tainted = true
	check("write", contracts.StatusPolicyDenied, contracts.EffectDeny, all...)
	f.bus.tainted = false
	f.bus.reserve = func(r ReserveRequest) (Reserved, error) {
		if len(r.Quotas) > 0 {
			return Reserved{}, &QuotaError{RuleIDs: []string{"rate"}}
		}
		return Reserved{ID: r.ID, AuditID: r.AuditID}, nil
	}
	check("write", contracts.StatusQuotaExceeded, contracts.EffectAllow, append([]string{"reserve"}, all...)...)
	if e := f.last(); len(e.Reservation.Quotas) != 0 || !slices.Equal(e.RuleIDs, []string{"rate"}) {
		t.Errorf("audited %+v", e)
	}
	f.bus.reserve = fail[Reserved](&ConflictError{AuditID: contracts.NewAuditID()})
	check("write", contracts.StatusInDoubtConflict, contracts.EffectAllow, "reserve", "audit", "call")

	// Shadow mode does not switch off the safety net.
	f.bus.reserve = fail[Reserved](ErrCoordUnavailable)
	f.want(f.do("write", OutcomeDone), contracts.StatusCoordUnavailable, "reserve", "audit")
	f.bus.reserve, f.bus.auditErr = nil, ErrCoordUnavailable
	f.want(f.do("write", OutcomeDone), contracts.StatusAuditUnavailable, "reserve", "send", "audit", "settle RELEASED", "audit")
	if err := f.Revocations.Apply(f.agent.Tenant, KillSwitch{TargetTenant(), true}, 1); err != nil {
		t.Fatal(err)
	}
	f.want(f.do("write", OutcomeDone), contracts.StatusAgentRevoked, "audit")
}

// TestReserveRequest checks what Redis is told about a call.
func TestReserveRequest(t *testing.T) {
	f := setup(t)
	var got ReserveRequest
	f.bus.reserve = func(r ReserveRequest) (Reserved, error) { got = r; return Reserved{ID: r.ID, AuditID: r.AuditID}, nil }
	f.do("money", OutcomeDone)
	if got.Amount == nil || *got.Amount != 100 || got.Write || len(got.Quotas) != 1 || got.Hold != sendWindow || !got.Approval.IsZero() {
		t.Errorf("read with a money cap = %+v", got)
	}
	f.do("write", OutcomeDone)
	if !got.Write || !got.RetrySafe || got.Token != f.agent.ID || got.Connector != "c" || got.Tool != "write" || len(got.ArgsSHA256) != 64 {
		t.Errorf("write = %+v", got)
	}
	// A sweep must not judge the call before it has timed out and been settled.
	if s := f.bus.sent; s.ID != got.ID || s.Token != f.agent.ID || s.Agent != f.agent.Agent || s.Timeout != f.CallTimeout+settleMargin {
		t.Errorf("sent = %+v", s)
	}
	f.profile = ""
	f.publish(2, testPack, contracts.ModeEnforce, contracts.CallerSharedBot)
	f.do("write", OutcomeDone)
	if !got.Write || got.RetrySafe {
		t.Errorf("write without a profile = %+v, want no retries", got)
	}
}

func TestRetryInDoubt(t *testing.T) {
	f := setup(t)
	first, audit := contracts.NewReservationID(), contracts.NewAuditID()
	f.bus.reserve = func(ReserveRequest) (Reserved, error) { return Reserved{ID: first, AuditID: audit, Retry: true}, nil }
	f.bus.settled = contracts.StateInDoubt // whatever the vendor says now
	var key string
	f.Do(t.Context(), f.call("write"), func(_ context.Context, d Dispatch) Outcome { key = d.IdempotencyKey; return OutcomeRejected })
	if key != IdempotencyKey(first) {
		t.Errorf("the retry has key %q, want the first one's", key)
	}
	for _, e := range f.bus.events {
		if e.Reservation.State != contracts.StateInDoubt || e.Reservation.AuditID != audit {
			t.Errorf("audited %+v", e.Reservation)
		}
	}
	// A retry that is stopped leaves the first call in doubt.
	f.bus.steps, f.bus.sendErr = nil, ErrRevoked
	f.want(f.do("write", OutcomeDone), contracts.StatusAgentRevoked, "reserve", "send", "audit")
	if e := f.last(); e.Reservation.State != contracts.StateInDoubt {
		t.Errorf("audited %+v", e.Reservation)
	}
}

func TestSettleFails(t *testing.T) {
	for outcome, want := range map[Outcome]contracts.ReservationState{
		OutcomeDone: contracts.StateCommitted, OutcomeRejected: contracts.StateInDoubt, OutcomeUnknown: contracts.StateInDoubt,
	} {
		f := setup(t)
		f.bus.settleErr = ErrCoordUnavailable
		if r := f.do("write", outcome); r.Deny != nil || f.last().Reservation.State != want {
			t.Errorf("outcome %d: audited state %d, want %d", outcome, f.last().Reservation.State, want)
		}
	}
}

func TestAgentHangsUp(t *testing.T) {
	f := setup(t)
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	f.want(f.Do(gone, f.call("write"), nil), contracts.StatusCanceled, "reserve", "cancel", "audit")

	for tool, cut := range map[string]bool{"write": false, "read": true} {
		ctx, cancel := context.WithCancel(t.Context())
		f.Do(ctx, f.call(tool), func(ctx context.Context, _ Dispatch) Outcome {
			cancel()
			if (ctx.Err() != nil) != cut {
				t.Errorf("%s: cut off = %t, want %t", tool, ctx.Err() != nil, cut)
			}
			if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > time.Minute {
				t.Errorf("%s: no time limit", tool)
			}
			return OutcomeDone
		})
	}
	if s := f.last().Reservation; s != nil && s.State != contracts.StateCommitted {
		t.Errorf("the write was not settled: %+v", s)
	}
}

func TestTaint(t *testing.T) {
	f := setup(t)
	f.agent.Human = &auth.Human{Sub: "ana", Groups: []string{"finance"}}
	f.want(f.do("page", OutcomeDone), "", "audit", "taint ana", "call")
	f.want(f.do("team", OutcomeDone), "", "reserve", "send", "audit", "call", "settle COMMITTED", "audit")
	if e := f.last(); e.HumanSub != "ana" {
		t.Errorf("audited person %q", e.HumanSub)
	}
	// Redis fails just when the taint is written, and is back for the next call.
	f.bus.taintErr = ErrCoordUnavailable
	f.want(f.do("page", OutcomeDone), "", "audit", "taint ana", "call")
	f.bus.taintErr = nil
	f.want(f.do("write", OutcomeDone), contracts.StatusPolicyDenied, "audit")
	f.agent.Human = &auth.Human{Sub: "ben"}
	f.want(f.do("write", OutcomeDone), "", "reserve", "send", "audit", "call", "settle COMMITTED", "audit")
	f.agent.Human = &auth.Human{Sub: "ana"}
	f.clock = start.Add(30*time.Minute - 1)
	f.want(f.do("write", OutcomeDone), contracts.StatusPolicyDenied, "audit")
	f.clock = start.Add(30 * time.Minute)
	f.want(f.do("write", OutcomeDone), "", "reserve", "send", "audit", "call", "settle COMMITTED", "audit")

	// Only a shared bot has a taint per person.
	f.publish(2, testPack, contracts.ModeEnforce, contracts.CallerSingleOwner)
	f.want(f.do("page", OutcomeDone), "", "audit", "taint", "call")

	// The trigger comes from the token.
	f.agent.Human.Groups, f.agent.Trigger = []string{"finance"}, contracts.TriggerCron
	f.want(f.do("team", OutcomeDone), contracts.StatusPolicyDenied, "audit")
}

func TestAuditEvent(t *testing.T) {
	f := setup(t)
	c := f.call("money")
	c.Args["api_key"] = "canary-secret"
	r := f.Do(t.Context(), c, func(context.Context, Dispatch) Outcome { return OutcomeDone })
	first, last := f.bus.events[0], f.last()
	if first.ID != r.AuditID || first.TenantID != f.agent.Tenant || first.AgentID != f.agent.Agent || first.Connector != "c" || first.Tool != "money" ||
		first.PolicyVersion != 1 || !first.OccurredAt.Equal(start) || first.Trigger != contracts.TriggerInteractive || !slices.Equal(first.RuleIDs, []string{"p/reads"}) {
		t.Errorf("event = %+v", first)
	}
	res := last.Reservation
	if last.ID == first.ID || res.Write || *res.Amount != 100 || res.Currency != "USD" || res.SentAt == nil || len(res.Quotas) != 1 || res.Quotas["agent:p/spend"] != 3600 {
		t.Errorf("reservation = %+v", res)
	}
	if len(first.ArgsSHA256) != 64 || strings.Contains(string(first.RedactedArgs)+f.log.String(), "canary") {
		t.Errorf("arguments = %s, %s", first.ArgsSHA256, first.RedactedArgs)
	}
}

func TestHashArgs(t *testing.T) {
	hash := func(raw string) string {
		t.Helper()
		args, err := policy.ParseArgs([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		h, err := hashArgs(args)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	if hash(`{"a":1,"b":{"c":[1,2],"d":"x"}}`) != hash(` { "b": {"d":"\u0078","c":[1, 2]}, "a": 1 }`) {
		t.Error("the same arguments have two hashes")
	}
	if none, err := hashArgs(nil); err != nil || none != hash("{}") || none != hash("") {
		t.Errorf("no arguments and empty ones differ: %v", err)
	}
	seen := map[string]string{}
	for _, raw := range []string{`{}`, `{"a":1}`, `{"a":"1"}`, `{"a":2}`, `{"a":null}`, `{"b":1}`, `{"a":[1]}`, `{"a":9007199254740993}`, `{"a":9007199254740992}`} {
		h := hash(raw)
		if seen[h] != "" {
			t.Errorf("%s and %s have the same hash", raw, seen[h])
		}
		seen[h] = raw
	}
}

// TestOnlyApprovedDefinitions covers the lockfile: what the upstream offers now must be what an
// operator has approved.
func TestOnlyApprovedDefinitions(t *testing.T) {
	for name, tt := range map[string]struct {
		offered string
		err     error
		status  contracts.DenyStatus
		why     string
	}{
		"changed":        {"other", nil, contracts.StatusPolicyDenied, "changed since it was approved"},
		"gone":           {"", nil, contracts.StatusPolicyDenied, "does not offer"},
		"server is down": {"sha", ErrUpstreamUnavailable, contracts.StatusUpstreamUnavailable, "cannot be reached"},
		"no key":         {"sha", ErrSecretUnavailable, contracts.StatusSecretUnavailable, "key cannot be fetched"},
		"broken":         {"sha", errors.New("boom"), contracts.StatusInternalError, "could not be checked"},
	} {
		// It is about the server, so an agent in shadow mode is stopped as well.
		for _, mode := range []contracts.Mode{contracts.ModeEnforce, contracts.ModeShadow} {
			for _, tool := range []string{"read", "write"} {
				f := setup(t)
				f.publish(2, testPack, mode, contracts.CallerSharedBot)
				f.offered = func(string) (string, error) { return tt.offered, tt.err }
				r := f.do(tool, OutcomeDone)
				f.want(r, tt.status, "audit")
				if r.Deny == nil || !strings.Contains(r.Deny.Violations[0].Message, tt.why) {
					t.Errorf("%s: %+v, want %q", name, r.Deny, tt.why)
				}
				if e := f.last(); e.Decision != contracts.EffectDeny || e.DenyStatus != tt.status || tt.err == nil && e.Mode != contracts.ModeEnforce {
					t.Errorf("%s: audited %+v", name, e)
				}
			}
		}
	}

	// A tool that nobody has approved is not even looked up, and neither is one that the rules deny.
	f := setup(t)
	f.offered = func(tool string) (string, error) { t.Errorf("%s was looked up", tool); return "sha", nil }
	f.want(f.do("other", OutcomeDone), contracts.StatusPolicyDenied, "audit")
	f.publish(2, strings.Replace(testPack, "[write, unlisted]", "[write, unlisted, new]", 1), contracts.ModeShadow, contracts.CallerSharedBot)
	r := f.do("new", OutcomeDone)
	f.want(r, contracts.StatusPolicyDenied, "audit")
	if !strings.Contains(r.Deny.Violations[0].Message, "not approved") {
		t.Errorf("new tool = %+v", r.Deny)
	}
	c := f.call("read")
	c.Connector = "unknown"
	f.want(f.Do(t.Context(), c, nil), contracts.StatusPolicyDenied, "audit")

	// A tool can change while the call waits for a person.
	f = setup(t)
	f.bus.reserve = held(contracts.ApprovalPending)
	f.bus.await = func(context.Context) (contracts.Approval, []byte, error) {
		f.offered = func(string) (string, error) { return "other", nil }
		return contracts.Approval{State: contracts.ApprovalApproved}, nil, nil
	}
	f.want(f.do("ask", OutcomeDone), contracts.StatusPolicyDenied, "reserve", "audit", "await", "cancel", "audit")
}

// TestDispatchHasTheCurrentConnector makes sure that a call never goes to an old address.
func TestDispatchHasTheCurrentConnector(t *testing.T) {
	f := setup(t)
	f.bus.reserve = held(contracts.ApprovalPending)
	f.bus.await = func(context.Context) (contracts.Approval, []byte, error) {
		f.profile = ""
		f.publish(2, testPack, contracts.ModeEnforce, contracts.CallerSharedBot)
		f.bus.reserve = nil
		return contracts.Approval{State: contracts.ApprovalApproved}, nil, nil
	}
	var got *policy.Connector
	f.Do(t.Context(), f.call("ask"), func(_ context.Context, d Dispatch) Outcome { got = d.Connector; return OutcomeDone })
	if got == nil || got.Slug != "c" || got.Profile != nil || got.Tenant != f.agent.Tenant {
		t.Errorf("connector = %+v, want the one of version 2", got)
	}
}

// TestHeldCallsAreLimited makes sure that waiting calls cannot fill a runtime.
func TestHeldCallsAreLimited(t *testing.T) {
	f := setup(t)
	other := contracts.NewTenantID()
	f.held = map[contracts.TenantID]int{other: 3}
	f.bus.reserve = held(contracts.ApprovalPending)
	c := f.call("ask")
	waits := 0
	c.OnWait = func() { waits++ }
	var second Result
	f.bus.await = func(ctx context.Context) (contracts.Approval, []byte, error) {
		second = f.Do(t.Context(), c, nil) // MaxHeld is 1, so this one must not wait
		if mine, others := f.Waiting(c.Agent.Tenant), f.Waiting(other); mine != 1 || others != 3 {
			t.Errorf("%d calls wait, and %d of the other tenant", mine, others)
		}
		<-ctx.Done()
		return contracts.Approval{}, nil, ctx.Err()
	}
	first := f.Do(t.Context(), c, nil)
	for name, r := range map[string]Result{"first": first, "second": second} {
		if r.Deny == nil || r.Deny.Status != contracts.StatusPendingApproval || r.Deny.ApprovalID.IsZero() || r.Deny.RetryAfter == 0 {
			t.Errorf("%s = %+v", name, r.Deny)
		}
	}
	if waits != 1 || len(f.held) != 1 {
		t.Errorf("%d calls waited, still held: %v", waits, f.held)
	}
}
