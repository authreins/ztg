package control

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/authreins/ztg/internal/auth"
	"github.com/authreins/ztg/internal/engine"
	"github.com/authreins/ztg/internal/policy"
	"github.com/authreins/ztg/internal/store/postgres"
	"github.com/authreins/ztg/internal/store/postgres/sqlcgen"
	"github.com/authreins/ztg/pkg/contracts"
	"github.com/authreins/ztg/pkg/ext"
)

func (g *gateway) buy(e *engine.Engine, what string, outcome engine.Outcome) engine.Result {
	c := g.pay(what)
	c.Tool, c.Definition = "buy", unchanged("buy")
	return e.Do(g.Context(), c, func(context.Context, engine.Dispatch) engine.Outcome { return outcome })
}

func (g *gateway) wantDeny(r engine.Result, want contracts.DenyStatus) {
	g.Helper()
	if r.Deny == nil || r.Deny.Status != want {
		g.Errorf("result = %+v, want %s", r.Deny, want)
	}
}

func (g *gateway) state(id contracts.ReservationID) string {
	g.Helper()
	return g.query("SELECT state FROM quota_reservations WHERE id = $1", id)
}

// open reserves a call the way a runtime does, and tells the audit log about it.
func (g *gateway) open(tool string, hold time.Duration, ask bool) (engine.ReserveRequest, contracts.AuditEvent) {
	g.Helper()
	ev := g.event()
	req := engine.ReserveRequest{
		ID: contracts.NewReservationID(), AuditID: ev.ID, Tenant: g.id, Agent: g.agent, Token: g.token, Connector: "shop", Tool: tool,
		ArgsSHA256: ev.ArgsSHA256, Write: true, Hold: hold,
	}
	if ask {
		req.Approval = contracts.NewApprovalID()
	}
	got, err := g.app.bus.Reserve(g.Context(), req)
	if err != nil {
		g.Fatal(err)
	}
	ev.Connector, ev.Tool, ev.Approval = req.Connector, req.Tool, got.Approval
	ev.Reservation = &contracts.Reservation{ID: req.ID, AuditID: ev.ID, Write: true, State: contracts.StateReserved}
	g.append(ev)
	g.eventually("the reservation is saved", func() bool { return g.state(req.ID) == "RESERVED" })
	return req, ev
}

func (g *gateway) send(req engine.ReserveRequest, timeout time.Duration) {
	g.Helper()
	if err := g.app.bus.Send(g.Context(), engine.SendRequest{ID: req.ID, Tenant: g.id, Agent: g.agent, Token: g.token, Timeout: timeout}); err != nil {
		g.Fatal(err)
	}
}

// age makes a reservation look as if nothing was heard of it for a while.
func (g *gateway) age(id contracts.ReservationID, d time.Duration) {
	g.Helper()
	if _, err := g.admin.Exec(g.Context(), "UPDATE quota_reservations SET created_at = created_at - $2::interval, updated_at = updated_at - $2::interval WHERE id = $1", id, d); err != nil {
		g.Fatal(err)
	}
}

func (g *gateway) redisState(id contracts.ReservationID) contracts.ReservationState {
	g.Helper()
	states, err := g.app.bus.States(g.Context(), g.id, []contracts.ReservationID{id})
	if err != nil {
		g.Fatal(err)
	}
	return states[id]
}

// TestRedisLosesEverything empties Redis below a gateway in use, with two replicas that
// both notice.
func TestRedisLosesEverything(t *testing.T) {
	hooks := ext.Defaults().Control
	g := newGateway(t, newConfig(t), hooks)
	g.replica(hooks)
	g.ready()
	e := g.runtime()
	e.Hold = 100 * time.Millisecond
	if tainted, err := g.app.bus.Tainted(t.Context(), g.id, g.agent, ""); err != nil || tainted {
		t.Errorf("a new tenant's agent is tainted: %t, %v", tainted, err)
	}

	for what, outcome := range map[string]engine.Outcome{"tea": engine.OutcomeDone, "milk": engine.OutcomeDone, "cake": engine.OutcomeUnknown} {
		if r := g.buy(e, what, outcome); r.Deny != nil {
			t.Fatalf("buy %s = %+v", what, r.Deny)
		}
	}
	ann := g.event()
	ann.AgentID, ann.HumanSub = contracts.NewAgentID(), "ann" // it never acts on its own
	g.append(ann)
	waiting := e.Do(t.Context(), g.pay("alice"), nil)
	g.wantDeny(waiting, contracts.StatusPendingApproval)
	other := contracts.NewTokenID()
	revoked := engine.TargetToken(g.agent, other)
	if err := g.app.store.SetKillSwitch(g.ctx, engine.KillSwitch{Target: revoked, On: true}, contracts.UserID{}, ""); err != nil {
		t.Fatal(err)
	}
	var before map[string]engine.Switch
	g.eventually("the kill-switch is in Redis", func() bool {
		before, _ = g.app.bus.KillSwitches(t.Context(), g.id)
		return len(before) == 1
	})
	g.eventually("everything is on record", func() bool {
		return g.query("SELECT string_agg(state, ' ' ORDER BY state) FROM quota_reservations") == "COMMITTED COMMITTED IN_DOUBT RESERVED" &&
			testRedis(t).XLen(t.Context(), "ztg:audit:stream").Val() == 0
	})

	// All at once, so that no replica sees a part of it.
	keys := testRedis(t).Keys(t.Context(), "ztg:*").Val()
	if err := testRedis(t).Del(t.Context(), keys...).Err(); err != nil {
		t.Fatal(err)
	}
	g.eventually("Redis is restored", func() bool {
		ok, err := g.app.bus.Ready(t.Context(), g.id)
		return err == nil && ok
	})
	g.wantDeny(g.buy(e, "bread", engine.OutcomeDone), contracts.StatusQuotaExceeded) // 3 of 3
	g.wantDeny(g.buy(e, "cake", engine.OutcomeDone), contracts.StatusInDoubtConflict)
	if after, err := g.app.bus.KillSwitches(t.Context(), g.id); err != nil || len(after) != 1 || after["token:"+other.String()] != before["token:"+other.String()] {
		t.Errorf("kill-switches = %v, %v, want %v", after, err, before)
	}
	for _, c := range []struct {
		agent contracts.AgentID
		human string
		want  bool
	}{{g.agent, "", true}, {g.agent, "ann", false}, {ann.AgentID, "", true}, {ann.AgentID, "ann", true}, {ann.AgentID, "bob", false}} {
		if tainted, err := g.app.bus.Tainted(t.Context(), g.id, c.agent, c.human); err != nil || tainted != c.want {
			t.Errorf("agent %s is tainted for %q: %t, %v, want %t", c.agent, c.human, tainted, err, c.want)
		}
	}
	if s := g.query("SELECT status FROM hitl_tickets WHERE id = $1", waiting.Deny.ApprovalID); s != "EXPIRED" {
		t.Errorf("the lost ticket is %s, want EXPIRED", s)
	}
	again := e.Do(t.Context(), g.pay("alice"), nil)
	g.wantDeny(again, contracts.StatusPendingApproval)
	if again.Deny.ApprovalID == waiting.Deny.ApprovalID {
		t.Error("the lost ticket is still in use")
	}
	g.runtime() // finds the policy again
}

// TestLeaseIsRenewed keeps a policy alive that was published with a short lease.
func TestLeaseIsRenewed(t *testing.T) {
	g := idleGateway(t)
	key := g.app.keys.Policy.Public().Key()
	round := func() contracts.PolicyBundle {
		t.Helper()
		if err := g.app.renewPolicy(g.ctx, g.id); err != nil {
			t.Fatal(err)
		}
		s, err := g.app.bus.LatestBundle(t.Context(), g.id)
		if err != nil {
			t.Fatal(err)
		}
		b, err := policy.Open(key, s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if err := g.app.renewPolicy(g.ctx, g.id); err != nil {
		t.Errorf("without a policy = %v", err)
	}
	g.publish(policyLease/2 - time.Minute)
	saved, err := g.app.store.ActivePolicy(g.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.app.bus.PublishBundle(t.Context(), key, g.id, saved); err != nil {
		t.Fatal(err)
	}
	b := round()
	if original, err := policy.Open(key, saved); err != nil || b.Version != 1 || b.PolicySHA256 != original.PolicySHA256 || len(b.Agents) != 1 {
		t.Errorf("renewed = version %d with hash %s, want %s, %v", b.Version, b.PolicySHA256, original.PolicySHA256, err)
	}
	if left := time.Until(b.LeaseExpiresAt); (left - policyLease).Abs() > time.Minute {
		t.Errorf("the lease lasts %s, want %s", left, policyLease)
	}
	if again := round(); !again.LeaseExpiresAt.Equal(b.LeaseExpiresAt) {
		t.Error("a fresh lease was renewed again")
	}
	g.publish(time.Hour)
	if b := round(); b.Version != 2 {
		t.Errorf("Redis has version %d, want 2", b.Version)
	}
}

// TestShutdownCutsUpkeepOff stops ztg-control while a round waits for Postgres.
func TestShutdownCutsUpkeepOff(t *testing.T) {
	g := idleGateway(t)
	g.publish(time.Hour)
	tx, err := g.admin.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Exec(t.Context(), "LOCK TABLE policy_versions"); err != nil { // only the upkeep reads it
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- g.app.Run(ctx) }()
	time.Sleep(500 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Run = %v", err)
		}
	case <-time.After(5 * time.Second):
		_ = tx.Rollback(t.Context())
		t.Errorf("the upkeep holds up the shutdown: %v", <-done)
	}
	if strings.Contains(g.logs.String(), "worker=maintain") {
		t.Errorf("the shutdown is logged as a failure:\n%s", g.logs)
	}
}

// TestForeignPolicyIsNotRenewed covers a changed master key, or someone who wrote a policy
// into Postgres. The rest of the tenant's data must still be looked after.
func TestForeignPolicyIsNotRenewed(t *testing.T) {
	g := newGateway(t, newConfig(t), ext.Defaults().Control)
	keys, err := auth.DeriveKeys(slices.Repeat([]byte{8}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.app.store.PublishPolicy(g.ctx, postgres.Publication{}, func(_ *sqlcgen.Queries, version int64) (contracts.SignedBundle, string, error) {
		b, err := policy.Build(policy.Source{TenantID: g.id, TenantSlug: "acme", Version: version, IssuedAt: time.Now(), Lease: time.Hour})
		if err != nil {
			return contracts.SignedBundle{}, "", err
		}
		s, err := policy.Sign(keys.Policy.Private(), b)
		return s, keys.Policy.ID, err
	}); err != nil {
		t.Fatal(err)
	}
	g.eventually("it is logged", func() bool { return strings.Contains(g.logs.String(), "publish it again") })
	if s, err := g.app.bus.LatestBundle(t.Context(), g.id); err == nil {
		t.Errorf("the foreign policy is in Redis: %s", s.Payload)
	}
	req, _ := g.open("buy", time.Millisecond, false)
	g.eventually("overdue calls are still swept", func() bool { return g.redisState(req.ID) == contracts.StateReleased })
}

// TestCrashedRuntime leaves calls behind at every point where a runtime can stop.
func TestCrashedRuntime(t *testing.T) {
	g := newGateway(t, newConfig(t), ext.Defaults().Control)
	g.ready()
	asked, ev := g.open("pay", 300*time.Millisecond, true)
	sent, _ := g.open("buy", time.Hour, false)
	g.send(sent, time.Millisecond)
	busy, _ := g.open("sell", time.Hour, false)
	g.send(busy, time.Hour)
	g.eventually("the overdue calls are swept", func() bool {
		return g.redisState(asked.ID) == contracts.StateReleased && g.redisState(sent.ID) == contracts.StateInDoubt
	})
	if s := g.state(sent.ID); s != "RESERVED" {
		t.Errorf("Postgres did not wait for the audit event: %s", s)
	}
	for _, r := range []engine.ReserveRequest{asked, sent, busy} {
		g.age(r.ID, 2*time.Minute)
	}
	g.eventually("Postgres knows", func() bool { return g.state(asked.ID) == "RELEASED" && g.state(sent.ID) == "IN_DOUBT" })
	if s := g.query("SELECT status FROM hitl_tickets WHERE id = $1", ev.Approval.ID); s != "EXPIRED" {
		t.Errorf("ticket = %s, want EXPIRED", s)
	}
	if s := g.state(busy.ID); s != "RESERVED" {
		t.Errorf("a call that is still running = %s", s)
	}
}

// TestLateProofOfSuccess is about a runtime that reached the vendor and the audit queue, but
// could not settle the call.
func TestLateProofOfSuccess(t *testing.T) {
	g := newGateway(t, newConfig(t), ext.Defaults().Control)
	g.ready()
	req, ev := g.open("buy", time.Hour, false)
	g.send(req, time.Millisecond)
	g.eventually("the call is in doubt", func() bool { return g.redisState(req.ID) == contracts.StateInDoubt })
	ev.ID = contracts.NewAuditID()
	done := *ev.Reservation
	done.State, done.SentAt = contracts.StateCommitted, new(time.Now().UTC())
	ev.Reservation = &done
	unknown := ev // Redis has forgotten this one, which must not hold up the queue
	unknown.ID, unknown.Reservation = contracts.NewAuditID(), new(done)
	unknown.Reservation.ID = contracts.NewReservationID()
	g.append(ev, unknown)
	g.eventually("Redis knows that it succeeded", func() bool { return g.redisState(req.ID) == contracts.StateCommitted })
	g.eventually("the queue is empty", func() bool { return testRedis(t).XLen(t.Context(), "ztg:audit:stream").Val() == 0 })
}

// TestForgottenCalls covers calls that Redis dropped before Postgres heard of their end.
func TestForgottenCalls(t *testing.T) {
	g := newGateway(t, newConfig(t), ext.Defaults().Control)
	g.ready()
	var ids []contracts.ReservationID
	for _, sent := range []bool{true, false, false} {
		ev := g.event()
		ev.Reservation = &contracts.Reservation{ID: contracts.NewReservationID(), AuditID: ev.ID, Write: true, State: contracts.StateReserved}
		if sent {
			ev.Reservation.SentAt = new(time.Now().UTC())
		}
		g.append(ev)
		ids = append(ids, ev.Reservation.ID)
	}
	g.eventually("they are saved", func() bool { return g.state(ids[2]) == "RESERVED" })
	g.age(ids[2], 23*time.Hour) // the event about its end may still come
	g.age(ids[0], 26*time.Hour)
	g.age(ids[1], 26*time.Hour)
	g.eventually("they are settled", func() bool { return g.state(ids[0]) == "IN_DOUBT" && g.state(ids[1]) == "RELEASED" })
	time.Sleep(3 * g.cfg.maintainPause)
	if s := g.state(ids[2]); s != "RESERVED" {
		t.Errorf("the recent call = %s, want RESERVED", s)
	}
}
