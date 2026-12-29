package redis

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	goredis "github.com/redis/go-redis/v9"

	"github.com/authreins/ztg/internal/auth"
	"github.com/authreins/ztg/internal/engine"
	"github.com/authreins/ztg/internal/policy"
	"github.com/authreins/ztg/packs"
	"github.com/authreins/ztg/pkg/contracts"
)

// These tests run the whole engine against a real Redis.

const enginePack = `version: 1
name: p
connector: stripe-api
rules:
  - {id: refunds, category: access_surface, effect: ALLOW, tools: [create_refund, list_refunds]}
  - {id: large, category: hitl_escalation, effect: REQUIRE_APPROVAL, tools: [create_refund], when: call.amount_cents > 5000}
quotas:
  - {id: rate, tools: [create_refund], window: 1h, max_calls: 5}
`

type engineFixture struct {
	*fixture
	*engine.Engine
	keys    auth.Keys
	holder  *policy.Holder
	pack    *policy.Document
	profile string
	calls   atomic.Int64
}

func setupEngine(t *testing.T) *engineFixture {
	t.Helper()
	return setupConnector(t, "stripe-api", enginePack)
}

// setupConnector uses a starter Connector Profile, and pack as the only policy.
func setupConnector(t *testing.T, connector, pack string) *engineFixture {
	t.Helper()
	f := &engineFixture{fixture: setup(t)}
	var err error
	if f.keys, err = auth.DeriveKeys(bytes.Repeat([]byte{7}, 32)); err != nil {
		t.Fatal(err)
	}
	library, err := packs.Load()
	if err != nil {
		t.Fatal(err)
	}
	if f.profile = string(library.ProfileSources[connector]); f.profile == "" {
		t.Fatalf("no profile %q", connector)
	}
	if f.pack, err = policy.ParsePack([]byte(pack)); err != nil {
		t.Fatal(err)
	}
	f.holder = policy.NewHolder(f.tenant, policyPub)
	f.publish(1, connector)
	f.Engine = f.runtime(f.holder)
	return f
}

// publish approves every tool of the fixture's profile.
func (f *engineFixture) publish(version int64, connector string) {
	f.Helper()
	profile, err := policy.ParseProfile([]byte(f.profile))
	if err != nil {
		f.Fatal(err)
	}
	c := contracts.Connector{Slug: connector, Kind: profile.Kind, BaseURL: "https://c.example", Secret: contracts.SecretRef{Provider: contracts.SecretSandbox}, Profile: f.profile}
	for _, op := range profile.Operations {
		c.Tools = append(c.Tools, contracts.ApprovedTool{Name: op.Tool, SHA256: "sha"})
	}
	b, err := policy.Build(policy.Source{TenantID: f.tenant, TenantSlug: "acme", Version: version, IssuedAt: f.clock, Lease: time.Hour, Connectors: []contracts.Connector{c}, Agents: []policy.AgentSource{
		{ID: f.agent, Slug: "a", CallerMode: contracts.CallerAutonomous, Packs: []*policy.Document{f.pack}},
	}})
	if err != nil {
		f.Fatal(err)
	}
	s, err := policy.Sign(policyKey, b)
	if err != nil {
		f.Fatal(err)
	}
	if err := f.holder.Accept(s); err != nil {
		f.Fatal(err)
	}
}

// runtime is one replica.
func (f *engineFixture) runtime(holder *policy.Holder) *engine.Engine {
	f.Helper()
	switches, err := f.q.KillSwitches(f.Context(), f.tenant)
	if err != nil {
		f.Fatal(err)
	}
	revocations := engine.NewRevocations()
	revocations.Load(f.tenant, switches)
	return &engine.Engine{
		Bus: f.q, Policy: func(contracts.TenantID) (*policy.Compiled, error) { return holder.Current(f.q.now()) },
		Revocations: revocations, PermitKey: f.keys.HITL.Public(), Log: slog.New(slog.DiscardHandler), Now: f.q.now,
		Hold: 100 * time.Millisecond, ApprovalTTL: hold, CallTimeout: time.Minute, MaxHeld: engine.DefaultMaxHeld,
	}
}

func (f *engineFixture) refund(charge string, amount int64) engine.Call {
	return engine.Call{
		Agent:     auth.Delegation{ID: f.token, Tenant: f.tenant, Agent: f.agent, Trigger: contracts.TriggerInteractive},
		Connector: "stripe-api", Tool: "create_refund", Args: map[string]any{"charge": charge, "amount": amount},
		Definition: func(context.Context, *policy.Connector) (string, error) { return "sha", nil },
	}
}

func (f *engineFixture) do(c engine.Call, outcome engine.Outcome) (engine.Result, string) {
	var key string
	r := f.Do(f.Context(), c, func(_ context.Context, d engine.Dispatch) engine.Outcome {
		f.calls.Add(1)
		key = d.IdempotencyKey
		return outcome
	})
	return r, key
}

func (f *engineFixture) want(r engine.Result, status contracts.DenyStatus) {
	f.Helper()
	var got contracts.DenyStatus
	if r.Deny != nil {
		got = r.Deny.Status
	}
	if got != status {
		f.Fatalf("status = %q, want %q", got, status)
	}
}

// approve signs a permit for a pending call, as the control plane does.
func (f *engineFixture) approve(d *contracts.GracefulDenyPayload) {
	f.Helper()
	var event contracts.AuditEvent
	if _, err := f.q.ConsumeAudit(f.Context(), "test", 0, func(_ context.Context, e contracts.AuditEvent) error {
		if e.Approval != nil && e.Approval.ID == d.ApprovalID {
			event = e
		}
		return nil
	}); err != nil {
		f.Fatal(err)
	}
	if event.Approval == nil {
		f.Fatal("the console was not told about the approval")
	}
	permit, err := auth.SignPermit(f.keys.HITL, auth.Permit{
		Tenant: event.TenantID, Approval: event.Approval.ID, Reservation: event.Reservation.ID, Agent: event.AgentID,
		Connector: event.Connector, Tool: event.Tool, ArgsSHA256: event.ArgsSHA256, ExpiresAt: event.Approval.ExpiresAt,
	})
	if err != nil {
		f.Fatal(err)
	}
	if err := f.q.Decide(f.Context(), f.tenant, engine.Decision{ID: d.ApprovalID, Approved: true, Permit: permit}); err != nil {
		f.Fatal(err)
	}
}

func TestEngineRace(t *testing.T) {
	f := setupEngine(t)
	var full atomic.Int64
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			r, _ := f.do(f.refund(fmt.Sprint("ch_", i), 100), engine.OutcomeDone)
			if r.Deny != nil && r.Deny.Status == contracts.StatusQuotaExceeded {
				full.Add(1)
			}
		})
	}
	wg.Wait()
	if f.calls.Load() != 5 || full.Load() != 15 {
		t.Errorf("%d calls went out and %d were denied, want 5 and 15", f.calls.Load(), full.Load())
	}
}

func TestEngineApproval(t *testing.T) {
	f := setupEngine(t)
	large := f.refund("ch_1", 10_000)
	pending, _ := f.do(large, engine.OutcomeDone)
	f.want(pending, contracts.StatusPendingApproval)
	again, _ := f.do(large, engine.OutcomeDone)
	f.want(again, contracts.StatusPendingApproval)
	if again.Deny.ApprovalID != pending.Deny.ApprovalID {
		t.Error("asking again opened a second request")
	}
	f.approve(pending.Deny)

	// Many retries at once, but one approval is good for one call.
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() { f.do(large, engine.OutcomeDone) })
	}
	wg.Wait()
	if f.calls.Load() != 1 {
		t.Errorf("%d calls went out, want 1", f.calls.Load())
	}
	// Other arguments need another approval.
	other, _ := f.do(f.refund("ch_1", 10_001), engine.OutcomeDone)
	f.want(other, contracts.StatusPendingApproval)
}

func TestEngineInDoubt(t *testing.T) {
	f := setupEngine(t)
	c := f.refund("ch_1", 100)
	first, key := f.do(c, engine.OutcomeUnknown)
	f.want(first, "")
	// The profile says that Stripe recognizes a repeat, so a retry may go out with the same key.
	retry, sameKey := f.do(c, engine.OutcomeRejected)
	f.want(retry, "")
	if key == "" || sameKey != key {
		t.Errorf("keys = %q and %q", key, sameKey)
	}
	// A refused retry proves nothing about the first call. A vendor like Alpaca gets no retry.
	f.profile = strings.Replace(f.profile, ", retry_safe: true", "", 1)
	f.publish(2, "stripe-api")
	blocked, _ := f.do(c, engine.OutcomeDone)
	f.want(blocked, contracts.StatusInDoubtConflict)
	if blocked.Deny.AuditID != first.AuditID || f.calls.Load() != 2 {
		t.Errorf("blocked by %s after %d calls, want %s after 2", blocked.Deny.AuditID, f.calls.Load(), first.AuditID)
	}
}

// TestEngineRetryOfEveryConnector sends one write per starter connector, loses its answer and
// asks again.
func TestEngineRetryOfEveryConnector(t *testing.T) {
	for connector, tt := range map[string]struct {
		tool  string
		retry bool
	}{
		"stripe-api": {"create_refund", true},
		"stripe":     {"stripe_api_write", false},
		"alpaca":     {"create_order", false},
		"twilio":     {"create_message", false},
	} {
		// Whatever the vendor answers to the retry, the first call stays in doubt.
		for _, status := range []int{400, 401, 404, 422, 429, 409, 500, 503} {
			t.Run(fmt.Sprint(connector, " ", status), func(t *testing.T) {
				f := setupConnector(t, connector, fmt.Sprintf(`version: 1
name: p
connector: %s
rules:
  - {id: writes, category: access_surface, effect: ALLOW, tools: [%s]}
quotas:
  - {id: one, tools: [%[2]s], window: 1h, max_calls: 1}
`, connector, tt.tool))
				c := f.refund("x", 100)
				c.Connector, c.Tool = connector, tt.tool
				_, key := f.do(c, engine.HTTPOutcome(502))
				again, sameKey := f.do(c, engine.HTTPOutcome(status))
				if tt.retry {
					f.want(again, "")
					if key == "" || sameKey != key {
						t.Errorf("keys = %q and %q, want the same", key, sameKey)
					}
				} else if f.want(again, contracts.StatusInDoubtConflict); f.calls.Load() != 1 {
					t.Error("the call went out twice")
				}
				id, err := contracts.ParseReservationID(strings.TrimPrefix(key, "ztg_res_"))
				if err != nil {
					t.Fatal(err)
				}
				f.settle(id, released, inDoubt)
				c.Args = map[string]any{"charge": "y"}
				full, _ := f.do(c, engine.OutcomeDone)
				f.want(full, contracts.StatusQuotaExceeded)
				if err := f.q.Reconcile(t.Context(), f.tenant, id, false); err != nil {
					t.Fatal(err)
				}
				free, _ := f.do(c, engine.OutcomeDone)
				f.want(free, "")
			})
		}
	}
}

func TestEngineKillSwitch(t *testing.T) {
	f := setupEngine(t)
	// The switch is in Redis, but this runtime has not heard of it.
	if _, err := f.q.SetKillSwitch(t.Context(), f.tenant, engine.KillSwitch{Target: engine.TargetAgent(f.agent), On: true}, 1); err != nil {
		t.Fatal(err)
	}
	r, _ := f.do(f.refund("ch_1", 100), engine.OutcomeDone)
	f.want(r, contracts.StatusAgentRevoked)
	// A runtime that starts now knows it, also for reads.
	restarted := &engineFixture{fixture: f.fixture, Engine: f.runtime(nil)}
	read := f.refund("ch_1", 100)
	read.Tool = "list_refunds"
	r, _ = restarted.do(read, engine.OutcomeDone)
	f.want(r, contracts.StatusAgentRevoked)
	if f.calls.Load()+restarted.calls.Load() != 0 {
		t.Error("a call went out")
	}
}

func TestEngineWithoutRedis(t *testing.T) {
	f := setupEngine(t)
	down := NewBus(goredis.NewClient(&goredis.Options{Addr: "127.0.0.1:1", MaxRetries: -1, DialTimeout: 100 * time.Millisecond}))
	down.auditRetry = time.Millisecond
	f.Bus = down
	r, _ := f.do(f.refund("ch_1", 100), engine.OutcomeDone)
	f.want(r, contracts.StatusCoordUnavailable)
	if f.calls.Load() != 0 {
		t.Error("a write went out")
	}
	read := f.refund("ch_1", 100)
	read.Tool = "list_refunds"
	r, _ = f.do(read, engine.OutcomeDone)
	f.want(r, "")
	if f.calls.Load() != 1 || f.DroppedAudits(f.tenant) == 0 {
		t.Errorf("%d reads went out, %d events counted as dropped", f.calls.Load(), f.DroppedAudits(f.tenant))
	}
	if _, err := down.KillSwitches(t.Context(), f.tenant); !errors.Is(err, engine.ErrCoordUnavailable) {
		t.Errorf("KillSwitches = %v", err)
	}
}

func TestCancel(t *testing.T) {
	f := setup(t)
	cancel := func(id contracts.ReservationID, want contracts.ReservationState) {
		t.Helper()
		if got, err := f.q.Cancel(t.Context(), f.tenant, id); err != nil || got != want {
			t.Fatalf("Cancel = %d, %v, want %d", got, err, want)
		}
	}
	q := calls("q", 1, time.Hour)
	id := f.reserve(f.request("a", 1, q))
	f.wantFull(f.request("b", 1, q), "q")
	cancel(id, released)
	cancel(id, released)

	// Once a call is sent, only its outcome counts.
	id = f.reserve(f.request("b", 1, q))
	f.mustSend(id)
	cancel(id, reserved)
	f.wantFull(f.request("c", 1, q), "q")
	f.settle(id, inDoubt, inDoubt)
	cancel(id, inDoubt)
	if err := f.q.Reconcile(t.Context(), f.tenant, id, true); err != nil {
		t.Fatal(err)
	}
	cancel(id, committed)

	// A cancelled request cannot be approved any more.
	a := f.held(f.ask("d"), contracts.ApprovalPending)
	cancel(a.ID, released)
	f.wantState(a.Approval.ID, contracts.ApprovalExpired)
}

func TestKillSwitches(t *testing.T) {
	f := setup(t)
	get := func() map[string]engine.Switch {
		t.Helper()
		s, err := f.q.KillSwitches(t.Context(), f.tenant)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	if s := get(); len(s) != 0 {
		t.Errorf("switches = %v, want none", s)
	}
	for i, k := range []engine.KillSwitch{{Target: engine.TargetTenant(), On: true}, {Target: engine.TargetAgent(f.agent), On: true}, {Target: engine.TargetTenant()}} {
		if _, err := f.q.SetKillSwitch(t.Context(), f.tenant, k, int64(i+1)); err != nil {
			t.Fatal(err)
		}
	}
	agent, _ := engine.TargetAgent(f.agent).Key()
	tenant, _ := engine.TargetTenant().Key()
	if s := get(); len(s) != 2 || s[tenant] != (engine.Switch{Version: 3}) || s[agent] != (engine.Switch{On: true, Version: 2}) {
		t.Errorf("switches = %v", s)
	}
	if err := f.rdb.Del(t.Context(), f.key("coord:ready")).Err(); err != nil {
		t.Fatal(err)
	}
	if _, err := f.q.KillSwitches(t.Context(), f.tenant); !errors.Is(err, engine.ErrCoordUninitialized) {
		t.Errorf("KillSwitches without the tenant's data = %v", err)
	}
}

func TestReservedAuditID(t *testing.T) {
	f := setup(t)
	first := f.ask("a")
	f.held(first, contracts.ApprovalPending)
	if joined := f.held(f.ask("a"), contracts.ApprovalPending); joined.AuditID != first.AuditID {
		t.Errorf("a joined call points to %s, want %s", joined.AuditID, first.AuditID)
	}
	call := f.request("b", 1)
	call.RetrySafe = true
	f.run(call, inDoubt)
	again := f.request("b", 1)
	again.RetrySafe = true
	if got, err := f.q.Reserve(t.Context(), again); err != nil || !got.Retry || got.AuditID != call.AuditID {
		t.Errorf("a retry = %+v, %v, want it to point to %s", got, err, call.AuditID)
	}
}
