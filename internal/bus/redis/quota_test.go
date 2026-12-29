package redis

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	goredis "github.com/redis/go-redis/v9"

	"github.com/authreins/ztg/internal/engine"
	"github.com/authreins/ztg/pkg/contracts"
)

// These tests need a real Redis (`make dev-up`) and fail without one. Each test uses a
// tenant of its own.

const (
	reserved  = contracts.StateReserved
	committed = contracts.StateCommitted
	released  = contracts.StateReleased
	inDoubt   = contracts.StateInDoubt
)

type fixture struct {
	*testing.T
	q      *Bus
	rdb    *goredis.Client
	tenant contracts.TenantID
	agent  contracts.AgentID
	token  contracts.TokenID
	mu     sync.Mutex
	clock  time.Time
}

// setup uses a Redis database that is only for tests, because some streams are shared by
// all tenants.
func setup(t *testing.T) *fixture {
	t.Helper()
	rdb := goredis.NewClient(&goredis.Options{Addr: cmp.Or(os.Getenv("ZTG_TEST_REDIS_ADDR"), "127.0.0.1:56379"), DB: 9})
	f := &fixture{
		T: t, q: NewBus(rdb), rdb: rdb, clock: time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC),
		tenant: contracts.NewTenantID(), agent: contracts.NewAgentID(), token: contracts.NewTokenID(),
	}
	f.q.now = func() time.Time {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.clock
	}
	t.Cleanup(func() {
		ctx := context.Background()
		f.checkGlobalKeys(ctx)
		if err := rdb.Del(ctx, PolicyStream, KillSwitchStream, auditStream).Err(); err != nil {
			t.Error(err)
		}
		if keys := f.keys(ctx); len(keys) > 0 {
			if err := rdb.Del(ctx, keys...).Err(); err != nil {
				t.Error(err)
			}
		}
		_ = rdb.Close()
	})
	if err := rdb.Set(t.Context(), f.key("coord:ready"), "1", 0).Err(); err != nil {
		t.Fatalf("Redis is needed (`make dev-up`): %v", err)
	}
	return f
}

func (f *fixture) key(name string) string { return tenantPrefix(f.tenant) + name }

func (f *fixture) keys(ctx context.Context) []string {
	it := f.rdb.Scan(ctx, 0, "*"+f.tenant.String()+"*", 1000).Iterator()
	keys := slices.Collect(it.Vals(ctx))
	if err := it.Err(); err != nil {
		f.Error(err)
	}
	return keys
}

var tenantKey = regexp.MustCompile(`^ztg:\{[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\}:.`)

// checkGlobalKeys runs after every test. It allows only what docs/ARCHITECTURE.md §5.6 lists.
func (f *fixture) checkGlobalKeys(ctx context.Context) {
	allowed := []string{"ztg:events:policy", "ztg:events:killswitch", "ztg:audit:stream", "ztg:runtime:nodes", "ztg:versions:all"}
	it := f.rdb.Scan(ctx, 0, "*", 1000).Iterator()
	for key := range it.Vals(ctx) {
		if !tenantKey.MatchString(key) && !slices.Contains(allowed, key) {
			f.Errorf("%q is neither a tenant's key nor an allowed global one", key)
		}
	}
	if err := it.Err(); err != nil {
		f.Error(err)
	}
}

func (f *fixture) advance(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.clock = f.clock.Add(d)
}

func (f *fixture) request(args string, amount contracts.Cents, quotas ...contracts.Quota) engine.ReserveRequest {
	return engine.ReserveRequest{
		ID: contracts.NewReservationID(), AuditID: contracts.NewAuditID(), Tenant: f.tenant, Agent: f.agent, Token: f.token,
		Connector: "stripe-api", Tool: "create_refund", ArgsSHA256: args, Write: true, Amount: &amount, Quotas: quotas, Hold: time.Minute,
	}
}

func (f *fixture) reserve(r engine.ReserveRequest) contracts.ReservationID {
	f.Helper()
	got, err := f.q.Reserve(f.Context(), r)
	if err != nil {
		f.Fatalf("Reserve: %v", err)
	}
	return got.ID
}

func (f *fixture) send(id contracts.ReservationID) error {
	return f.q.Send(f.Context(), engine.SendRequest{ID: id, Tenant: f.tenant, Agent: f.agent, Token: f.token, Timeout: 30 * time.Second})
}

func (f *fixture) mustSend(id contracts.ReservationID) {
	f.Helper()
	if err := f.send(id); err != nil {
		f.Fatalf("Send: %v", err)
	}
}

func (f *fixture) settle(id contracts.ReservationID, to, want contracts.ReservationState) {
	f.Helper()
	if got, err := f.q.Settle(f.Context(), f.tenant, id, to); err != nil || got != want {
		f.Fatalf("Settle(%d) = %d, %v, want %d", to, got, err, want)
	}
}

// run takes a new call to the given state.
func (f *fixture) run(r engine.ReserveRequest, to contracts.ReservationState) contracts.ReservationID {
	f.Helper()
	id := f.reserve(r)
	f.mustSend(id)
	f.settle(id, to, to)
	return id
}

func (f *fixture) wantFull(r engine.ReserveRequest, ids ...string) {
	f.Helper()
	_, err := f.q.Reserve(f.Context(), r)
	if full, ok := errors.AsType[*engine.QuotaError](err); !ok || !slices.Equal(full.RuleIDs, ids) {
		f.Fatalf("Reserve = %v, want quotas %v full", err, ids)
	}
}

func (f *fixture) wantConflict(err error, earlier contracts.ReservationID, running bool) {
	f.Helper()
	c, ok := errors.AsType[*engine.ConflictError](err)
	if !ok || c.Earlier != earlier || c.Running != running || c.AuditID.IsZero() {
		f.Fatalf("error = %v, want a conflict with %s, running = %t", err, earlier, running)
	}
}

func calls(id string, n int64, window time.Duration) contracts.Quota {
	return contracts.Quota{ID: id, Scope: contracts.QuotaScopeAgent, WindowSeconds: int64(window / time.Second), MaxCalls: &n}
}

func cents(id string, n contracts.Cents, window time.Duration) contracts.Quota {
	return contracts.Quota{ID: id, Scope: contracts.QuotaScopeAgent, WindowSeconds: int64(window / time.Second), MaxCents: &n, Currency: "USD"}
}

func org(q contracts.Quota) contracts.Quota { q.Scope = contracts.QuotaScopeOrg; return q }

func TestQuotaRace(t *testing.T) {
	for name, quota := range map[string]contracts.Quota{
		"calls":         calls("q", 5, time.Hour),
		"money":         cents("q", 1099, time.Hour), // room for 5 calls of 200, not 6
		"shared by org": org(cents("q", 1000, time.Hour)),
	} {
		t.Run(name, func(t *testing.T) {
			f := setup(t)
			var succeeded, denied, other int
			var wg sync.WaitGroup
			var mu sync.Mutex
			for i := range 20 {
				wg.Go(func() {
					r := f.request(fmt.Sprint("args", i), 200, quota)
					if quota.Scope == contracts.QuotaScopeOrg {
						r.Agent = contracts.NewAgentID() // every agent draws from the same bucket
					}
					_, err := f.q.Reserve(t.Context(), r)
					mu.Lock()
					defer mu.Unlock()
					if _, full := errors.AsType[*engine.QuotaError](err); full {
						denied++
					} else if err == nil {
						succeeded++
					} else {
						other++
						t.Error(err)
					}
				})
			}
			wg.Wait()
			if succeeded != 5 || denied != 15 || other != 0 {
				t.Errorf("succeeded %d, denied %d, other %d, want 5, 15, 0", succeeded, denied, other)
			}
		})
	}
}

func TestAllQuotasOrNone(t *testing.T) {
	f := setup(t)
	small, large, shared := cents("small", 500, time.Hour), cents("large", 10_000, time.Hour), org(calls("org", 2, time.Hour))
	f.wantFull(f.request("a", 501, large, shared, small), "small")
	// Nothing was taken from the other two, so both org calls are still free.
	first := f.reserve(f.request("b", 1, large, shared))
	f.reserve(f.request("c", 1, large, shared))
	f.wantFull(f.request("d", 10_000, large, shared), "large", "org")
	// Releasing gives back both the agent's and the organization's share.
	f.settle(first, released, released)
	f.reserve(f.request("e", 9_999, large, shared))
	f.wantFull(f.request("f", 1, large), "large")
}

// TestCapChangedFromCallsToMoney keeps the spend when an edited rule caps something else.
func TestCapChangedFromCallsToMoney(t *testing.T) {
	f := setup(t)
	f.run(f.request("a", 60, calls("q", 5, time.Hour)), committed)
	f.wantFull(f.request("b", 41, cents("q", 100, time.Hour)), "q")
	f.wantFull(f.request("c", 0, calls("q", 1, time.Hour)), "q")
}

func TestAgentsHaveTheirOwnBudget(t *testing.T) {
	f := setup(t)
	q := calls("q", 1, time.Hour)
	f.reserve(f.request("a", 0, q))
	f.wantFull(f.request("b", 0, q), "q")
	f.agent = contracts.NewAgentID()
	f.reserve(f.request("a", 0, q))
	f.wantFull(f.request("b", 0, calls("zero", 0, time.Hour)), "zero")
}

func TestRollingWindow(t *testing.T) {
	f := setup(t)
	q := cents("q", 100, time.Hour)
	f.run(f.request("a", 60, q), committed)
	f.advance(30 * time.Minute)
	f.run(f.request("b", 40, q), inDoubt) // money in doubt counts too
	f.advance(30*time.Minute - time.Millisecond)
	f.wantFull(f.request("c", 1, q), "q")
	f.advance(time.Millisecond) // the first call is now an hour old
	f.run(f.request("d", 60, q), committed)
	f.wantFull(f.request("e", 1, q), "q")
	f.advance(30 * time.Minute)
	f.reserve(f.request("f", 40, q))
	f.wantFull(f.request("g", 1, q), "q")
}

func TestHeldBudgetDoesNotAgeOut(t *testing.T) {
	f := setup(t)
	q := cents("q", 100, time.Minute)
	r := f.request("a", 100, q)
	r.Hold = 30 * time.Minute // waiting for approval
	id := f.reserve(r)
	f.advance(29 * time.Minute)
	f.wantFull(f.request("b", 1, q), "q")
	f.mustSend(id)
	f.advance(59 * time.Second) // the window starts when the call is sent
	f.wantFull(f.request("b", 1, q), "q")
	f.advance(time.Second)
	f.reserve(f.request("b", 100, q))
}

func TestLargeAmountsStayExact(t *testing.T) {
	f := setup(t)
	const limit = 1<<52 - 1 // Lua prints numbers this long as 4.5036e+15 by default
	q := cents("q", limit, time.Hour)
	first := f.reserve(f.request("a", limit-1, q))
	f.wantFull(f.request("b", 2, q), "q")
	f.reserve(f.request("c", 1, q))
	f.wantFull(f.request("d", 1, q), "q")
	f.settle(first, released, released)
	f.wantFull(f.request("e", limit, q), "q")
	f.reserve(f.request("f", limit-1, q))
	for _, amount := range []contracts.Cents{-1, maxAmount + 1} {
		if _, err := f.q.Reserve(t.Context(), f.request("g", amount, q)); err == nil {
			t.Errorf("amount %d was accepted", amount)
		}
	}
}

func TestStateMachine(t *testing.T) {
	type step struct {
		to, want contracts.ReservationState // want zero means ErrNotReserved
	}
	for name, tt := range map[string]struct {
		send  bool
		steps []step
		room  bool // whether the budget is free again at the end
	}{
		"sent and confirmed":           {true, []step{{committed, committed}}, false},
		"sent and proven rejected":     {true, []step{{released, released}}, true},
		"never sent":                   {false, []step{{released, released}}, true},
		"committed without being sent": {false, []step{{committed, 0}}, false},
		"in doubt without being sent":  {false, []step{{inDoubt, 0}}, false},
		"in doubt, retry succeeds":     {true, []step{{inDoubt, inDoubt}, {committed, committed}}, false},
		"in doubt, retry is rejected":  {true, []step{{inDoubt, inDoubt}, {released, inDoubt}, {released, inDoubt}}, false},
		"in doubt twice":               {true, []step{{inDoubt, inDoubt}, {inDoubt, inDoubt}}, false},
		"commit is final":              {true, []step{{committed, committed}, {released, committed}, {inDoubt, committed}, {committed, committed}}, false},
		"release is final":             {true, []step{{released, released}, {released, released}, {committed, 0}, {inDoubt, 0}}, true},
	} {
		t.Run(name, func(t *testing.T) {
			f := setup(t)
			q := cents("q", 100, time.Hour)
			id := f.reserve(f.request("a", 100, q))
			if tt.send {
				f.mustSend(id)
			}
			for _, s := range tt.steps {
				if s.want != 0 {
					f.settle(id, s.to, s.want)
				} else if _, err := f.q.Settle(t.Context(), f.tenant, id, s.to); !errors.Is(err, engine.ErrNotReserved) {
					t.Errorf("Settle(%d) = %v, want ErrNotReserved", s.to, err)
				}
			}
			if tt.room {
				f.reserve(f.request("b", 100, q))
			} else {
				f.wantFull(f.request("b", 1, q), "q")
			}
		})
	}
}

func TestSettleUnknown(t *testing.T) {
	f := setup(t)
	for _, to := range []contracts.ReservationState{committed, released, inDoubt} {
		if _, err := f.q.Settle(t.Context(), f.tenant, contracts.NewReservationID(), to); !errors.Is(err, engine.ErrNotReserved) {
			t.Errorf("Settle(%d) of nothing = %v, want ErrNotReserved", to, err)
		}
	}
	for _, to := range []contracts.ReservationState{0, reserved} {
		if _, err := f.q.Settle(t.Context(), f.tenant, f.reserve(f.request("a", 1)), to); err == nil {
			t.Errorf("Settle(%d) was accepted", to)
		}
	}
}

func TestReconcile(t *testing.T) {
	f := setup(t)
	q := cents("q", 100, time.Hour)
	id := f.run(f.request("a", 100, q), inDoubt)
	if err := f.q.Reconcile(t.Context(), f.tenant, id, false); err != nil {
		t.Fatal(err)
	}
	// The budget is free, and the same call may run again.
	id = f.run(f.request("a", 100, q), inDoubt)
	if err := f.q.Reconcile(t.Context(), f.tenant, id, true); err != nil {
		t.Fatal(err)
	}
	f.wantFull(f.request("a", 1, q), "q")
	for name, id := range map[string]contracts.ReservationID{
		"already reconciled": id, "only reserved": f.reserve(f.request("b", 0)), "unknown": contracts.NewReservationID(),
	} {
		if err := f.q.Reconcile(t.Context(), f.tenant, id, false); !errors.Is(err, engine.ErrNotReserved) {
			t.Errorf("Reconcile of a call that is %s = %v, want ErrNotReserved", name, err)
		}
	}
}

func TestRetryInDoubt(t *testing.T) {
	quota := cents("q", 150, time.Hour)
	for _, tt := range []struct {
		name        string
		first, next bool // retry safe
		age         time.Duration
		retry       bool
	}{
		{"safe", true, true, 0, true},
		{"safe, at 10 minutes", true, true, 10 * time.Minute, true},
		{"safe, after 10 minutes", true, true, 10*time.Minute + time.Millisecond, false},
		{"not safe", false, false, 0, false},
		{"safe only now", false, true, 0, false},
		{"no longer safe", true, false, 0, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := setup(t)
			r := f.request("a", 100, quota)
			r.RetrySafe = tt.first
			id := f.run(r, inDoubt)
			f.advance(tt.age)
			r = f.request("a", 100, quota)
			r.RetrySafe = tt.next
			got, err := f.q.Reserve(t.Context(), r)
			if !tt.retry {
				f.wantConflict(err, id, false)
				return
			}
			// The same reservation, so the same key, and no second charge to the quota.
			if err != nil || got.ID != id || !got.Retry || got.AuditID.IsZero() || got.AuditID == r.AuditID {
				t.Fatalf("Reserve = %+v, %v, want a retry of %s", got, err, id)
			}
			f.reserve(f.request("other", 50, quota))
			f.mustSend(id)
			f.settle(id, released, inDoubt)
			if _, err := f.q.Reserve(t.Context(), r); err != nil {
				t.Fatalf("second retry: %v", err)
			}
			f.mustSend(id)
			f.settle(id, committed, committed)
			if err := f.send(id); !errors.Is(err, engine.ErrNotReserved) {
				t.Errorf("sending a committed call = %v, want ErrNotReserved", err)
			}
		})
	}
}

// TestRetryNeedsApprovalToo covers a policy that starts to ask for approval after the first
// attempt went out.
func TestRetryNeedsApprovalToo(t *testing.T) {
	f := setup(t)
	r := f.request("a", 100)
	r.RetrySafe = true
	id := f.run(r, inDoubt)
	ask := f.ask("a")
	ask.RetrySafe = true
	_, err := f.q.Reserve(t.Context(), ask)
	f.wantConflict(err, id, false)

	// If the first attempt was approved, its retry is the same approved call.
	ask = f.ask("b")
	ask.RetrySafe = true
	f.held(ask, contracts.ApprovalPending)
	f.decide(ask.Approval, true)
	f.mustSend(ask.ID)
	f.settle(ask.ID, inDoubt, inDoubt)
	again := f.ask("b")
	again.RetrySafe = true
	if got, err := f.q.Reserve(t.Context(), again); err != nil || !got.Retry || got.ID != ask.ID {
		t.Errorf("Reserve = %+v, %v, want a retry of %s", got, err, ask.ID)
	}
}

// TestLongerQuotaKeepsTheCallLonger covers a policy that gains a quota with a longer window
// while a call is in doubt or waits for approval.
func TestLongerQuotaKeepsTheCallLonger(t *testing.T) {
	week := cents("week", 100, 7*24*time.Hour)
	kept := func(f *fixture, id contracts.ReservationID) {
		t.Helper()
		print := f.rdb.HGet(t.Context(), f.key("res:"+id.String()), "print").Val()
		for _, key := range []string{"res:" + id.String(), "same:" + print} {
			if ttl := f.rdb.PTTL(t.Context(), f.key(key)).Val(); ttl < 7*24*time.Hour {
				t.Errorf("%s is kept for %s, want at least a week", key, ttl)
			}
		}
	}
	f := setup(t)
	r := f.request("a", 100)
	r.RetrySafe = true
	id := f.run(r, inDoubt)
	r = f.request("a", 100, week)
	r.RetrySafe = true
	f.reserve(r)
	kept(f, id) // even if the retry never goes out
	f.mustSend(id)
	kept(f, id)
	f.settle(id, inDoubt, inDoubt)
	r = f.request("a", 100) // the policy lost the quota again, but the call still counts there
	r.RetrySafe = true
	f.reserve(r)
	f.mustSend(id)
	kept(f, id)

	first := f.ask("b")
	f.held(first, contracts.ApprovalPending)
	f.settle(id, committed, committed)
	f.advance(7*24*time.Hour + time.Minute)
	first = f.ask("c")
	f.held(first, contracts.ApprovalPending)
	f.held(f.ask("c", week), contracts.ApprovalPending)
	f.decide(first.Approval, true)
	f.mustSend(first.ID)
	kept(f, first.ID)
}

func TestUnsafeCallIsNotSentAgain(t *testing.T) {
	f := setup(t)
	id := f.run(f.request("a", 1), inDoubt)
	if err := f.send(id); !errors.Is(err, engine.ErrNotReserved) {
		t.Errorf("Send = %v, want ErrNotReserved", err)
	}
}

// TestRetryKeepsTheBudgetLonger checks that Redis does not drop a quota before the window
// of the retry has passed.
func TestRetryKeepsTheBudgetLonger(t *testing.T) {
	f := setup(t)
	r := f.request("a", 1, cents("q", 100, time.Hour))
	r.RetrySafe = true
	id := f.run(r, inDoubt)
	bucket := f.key("quota:agent:" + f.agent.String() + ":q")
	for _, key := range []string{bucket, bucket + ":cents"} {
		if err := f.rdb.Expire(t.Context(), key, 50*time.Minute).Err(); err != nil { // 10 minutes later
			t.Fatal(err)
		}
	}
	f.mustSend(id)
	for _, key := range []string{bucket, bucket + ":cents"} {
		if ttl := f.rdb.PTTL(t.Context(), key).Val(); ttl < 59*time.Minute {
			t.Errorf("%s is kept for %s, want an hour", key, ttl)
		}
	}
}

func TestRetryTooLateToSend(t *testing.T) {
	f := setup(t)
	r := f.request("a", 1)
	r.RetrySafe = true
	id := f.run(r, inDoubt)
	f.advance(10 * time.Minute)
	r = f.request("a", 1)
	r.RetrySafe = true
	if got, err := f.q.Reserve(t.Context(), r); err != nil || !got.Retry {
		t.Fatalf("Reserve = %+v, %v", got, err)
	}
	f.advance(time.Millisecond)
	if err := f.send(id); !errors.Is(err, engine.ErrNotReserved) {
		t.Errorf("Send = %v, want ErrNotReserved", err)
	}
}

// TestRetryAfterAShortWindow covers a quota window that ends before the retry does.
func TestRetryAfterAShortWindow(t *testing.T) {
	f := setup(t)
	short, added := cents("short", 100, time.Minute), cents("added", 100, time.Hour)
	r := f.request("a", 100, short)
	r.RetrySafe = true
	id := f.run(r, inDoubt)
	f.advance(2 * time.Minute)
	f.run(f.request("b", 100, short), committed)
	r = f.request("a", 100, short)
	r.RetrySafe = true
	f.wantFull(r, "short") // the money is spent on another call by now
	f.advance(time.Minute)
	r.Quotas = append(r.Quotas, added) // the policy changed in between
	if got, err := f.q.Reserve(t.Context(), r); err != nil || got.ID != id {
		t.Fatalf("Reserve = %+v, %v", got, err)
	}
	f.wantFull(f.request("c", 1, short, added), "short", "added")
	if err := f.q.Reconcile(t.Context(), f.tenant, id, false); err != nil {
		t.Fatal(err)
	}
	f.reserve(f.request("c", 100, short, added)) // both were given back
}

func TestIdenticalWrites(t *testing.T) {
	f := setup(t)
	a, b := f.reserve(f.request("a", 1)), f.reserve(f.request("a", 1))
	f.mustSend(a)
	// Neither a new one nor one that was already reserved may run beside the first.
	_, err := f.q.Reserve(t.Context(), f.request("a", 1))
	f.wantConflict(err, a, true)
	f.wantConflict(f.send(b), a, true)
	if err := f.send(b); !errors.Is(err, engine.ErrNotReserved) {
		t.Errorf("the second call = %v, want it released", err)
	}
	// Anything different about the call makes it another call.
	for name, edit := range map[string]func(*engine.ReserveRequest){
		"arguments": func(r *engine.ReserveRequest) { r.ArgsSHA256 = "b" },
		"tool":      func(r *engine.ReserveRequest) { r.Tool = "create_payout" },
		"connector": func(r *engine.ReserveRequest) { r.Connector = "stripe" },
		"agent":     func(r *engine.ReserveRequest) { r.Agent = contracts.NewAgentID() },
		"read":      func(r *engine.ReserveRequest) { r.Write = false },
	} {
		r := f.request("a", 1)
		edit(&r)
		if _, err := f.q.Reserve(t.Context(), r); err != nil {
			t.Errorf("another %s: %v", name, err)
		}
	}
	// Once the first has finished, the same call may be made again on purpose.
	f.settle(a, committed, committed)
	c := f.run(f.request("a", 1), inDoubt)
	d := f.request("a", 1)
	_, err = f.q.Reserve(t.Context(), d)
	f.wantConflict(err, c, false)
}

func TestInDoubtBlocksForADay(t *testing.T) {
	f := setup(t)
	id := f.run(f.request("a", 1, calls("q", 100, 48*time.Hour)), inDoubt)
	none := f.run(f.request("b", 1), inDoubt)
	for id, want := range map[contracts.ReservationID]time.Duration{id: 48 * time.Hour, none: 24 * time.Hour} {
		ttl, err := f.rdb.PTTL(t.Context(), f.key("res:"+id.String())).Result()
		if err != nil || ttl < want || ttl > want+time.Minute {
			t.Errorf("the reservation is kept for %s, %v, want %s", ttl, err, want)
		}
	}
	if ttl := f.rdb.PTTL(t.Context(), f.key("quota:agent:"+f.agent.String()+":q")).Val(); ttl < 48*time.Hour {
		t.Errorf("the quota is kept for %s, want its whole window", ttl)
	}
}

func TestSweep(t *testing.T) {
	f := setup(t)
	q := cents("q", 300, 24*time.Hour)
	waiting := f.reserve(f.request("a", 100, q))
	sent := f.reserve(f.request("b", 100, q))
	doubt := f.run(f.request("c", 100, q), inDoubt)
	f.mustSend(sent)
	if got, err := f.q.Sweep(t.Context(), f.tenant); err != nil || len(got) != 0 {
		t.Fatalf("early Sweep = %v, %v, want nothing", got, err)
	}
	f.advance(time.Minute) // both the hold and the call have timed out
	if err := f.send(waiting); !errors.Is(err, engine.ErrNotReserved) {
		t.Errorf("sending after the hold = %v, want ErrNotReserved", err)
	}
	waiting = f.reserve(f.request("a", 100, q)) // that gave the budget back
	f.advance(time.Minute)
	got, err := f.q.Sweep(t.Context(), f.tenant)
	slices.SortFunc(got, func(a, b Swept) int { return cmp.Compare(a.State, b.State) })
	if want := []Swept{{waiting, released}, {sent, inDoubt}}; err != nil || !slices.Equal(got, want) {
		t.Fatalf("Sweep = %v, %v, want %v", got, err, want)
	}
	f.wantFull(f.request("d", 101, q), "q") // 200 of 300 are in doubt
	f.reserve(f.request("d", 100, q))
	f.advance(20 * time.Hour)
	if got, err := f.q.Sweep(t.Context(), f.tenant); err != nil || len(got) != 1 || got[0].State != released {
		t.Errorf("later Sweep = %v, %v, want only the unsent call", got, err)
	}
	for _, id := range []contracts.ReservationID{sent, doubt} {
		f.settle(id, released, inDoubt)
	}
	// Redis has already dropped this one, so there is nothing to report.
	if err := f.rdb.Del(t.Context(), f.key("res:"+f.reserve(f.request("e", 1)).String())).Err(); err != nil {
		t.Fatal(err)
	}
	f.advance(time.Minute)
	if got, err := f.q.Sweep(t.Context(), f.tenant); err != nil || len(got) != 0 {
		t.Errorf("Sweep of a forgotten call = %v, %v, want nothing", got, err)
	}
	if n := f.rdb.ZCard(t.Context(), f.key("open")).Val(); n != 0 {
		t.Errorf("%d calls are still open", n)
	}
}

func TestKillSwitch(t *testing.T) {
	f := setup(t)
	q := cents("q", 100, time.Hour)
	version := int64(0)
	set := func(target engine.Target, on bool) {
		t.Helper()
		version++
		if _, err := f.q.SetKillSwitch(t.Context(), f.tenant, engine.KillSwitch{Target: target, On: on}, version); err != nil {
			t.Fatal(err)
		}
	}
	set(engine.TargetAgent(contracts.NewAgentID()), true)
	set(engine.TargetToken(contracts.NewAgentID(), contracts.NewTokenID()), true)
	for name, target := range map[string]engine.Target{"tenant": engine.TargetTenant(), "agent": engine.TargetAgent(f.agent), "token": engine.TargetToken(f.agent, f.token)} {
		id := f.reserve(f.request(name, 100, q)) // others are switched off, not this one
		set(target, true)
		if _, err := f.q.Reserve(t.Context(), f.request("x", 0)); !errors.Is(err, engine.ErrRevoked) {
			t.Errorf("%s: Reserve = %v, want ErrRevoked", name, err)
		}
		if err := f.send(id); !errors.Is(err, engine.ErrRevoked) {
			t.Errorf("%s: Send = %v, want ErrRevoked", name, err)
		}
		set(target, false)
		if err := f.send(id); !errors.Is(err, engine.ErrNotReserved) {
			t.Errorf("%s: Send after the switch went off = %v, want ErrNotReserved", name, err)
		}
	}
	f.reserve(f.request("y", 100, q)) // every stopped call gave its budget back

	r := f.request("retry", 0)
	r.RetrySafe = true
	id := f.run(r, inDoubt)
	set(engine.TargetAgent(f.agent), true)
	if err := f.send(id); !errors.Is(err, engine.ErrRevoked) {
		t.Errorf("Send of a retry = %v, want ErrRevoked", err)
	}
	f.settle(id, released, inDoubt)
}

func TestKillSwitchIgnoresOldChanges(t *testing.T) {
	f := setup(t)
	apply := func(on bool, version int64) {
		t.Helper()
		if _, err := f.q.SetKillSwitch(t.Context(), f.tenant, engine.KillSwitch{Target: engine.TargetTenant(), On: on}, version); err != nil {
			t.Fatal(err)
		}
	}
	apply(true, 7)
	apply(false, 6) // delivered late
	if _, err := f.q.Reserve(t.Context(), f.request("a", 0)); !errors.Is(err, engine.ErrRevoked) {
		t.Errorf("Reserve = %v, want ErrRevoked", err)
	}
	apply(false, 8)
	apply(true, 7) // delivered twice
	f.reserve(f.request("a", 0))
}

func TestLostRedisData(t *testing.T) {
	f := setup(t)
	id := f.reserve(f.request("a", 1))
	if err := f.rdb.Del(t.Context(), f.key("coord:ready")).Err(); err != nil {
		t.Fatal(err)
	}
	if _, err := f.q.Reserve(t.Context(), f.request("b", 1)); !errors.Is(err, engine.ErrCoordUninitialized) {
		t.Errorf("Reserve = %v, want ErrCoordUninitialized", err)
	}
	if err := f.send(id); !errors.Is(err, engine.ErrCoordUninitialized) {
		t.Errorf("Send = %v, want ErrCoordUninitialized", err)
	}
}

func TestRedisDown(t *testing.T) {
	f := setup(t)
	down := goredis.NewClient(&goredis.Options{Addr: "127.0.0.1:1", MaxRetries: -1, DialerRetries: 1})
	defer func() { _ = down.Close() }()
	id := f.reserve(f.request("a", 1))
	f.q.rdb = down
	if _, err := f.q.Reserve(t.Context(), f.request("b", 1)); !errors.Is(err, engine.ErrCoordUnavailable) {
		t.Errorf("Reserve = %v, want ErrCoordUnavailable", err)
	}
	if err := f.send(id); !errors.Is(err, engine.ErrCoordUnavailable) {
		t.Errorf("Send = %v, want ErrCoordUnavailable", err)
	}
	if _, err := f.q.Settle(t.Context(), f.tenant, id, committed); !errors.Is(err, engine.ErrCoordUnavailable) {
		t.Errorf("Settle = %v, want ErrCoordUnavailable", err)
	}
}

// TestLostReplies sends scripts again as the client library does when a reply is lost.
func TestLostReplies(t *testing.T) {
	f := setup(t)
	r := f.request("a", 60, cents("q", 100, time.Hour))
	id := f.reserve(r)
	if again := f.reserve(r); again != id {
		t.Errorf("the repeat got reservation %s, want %s", again, id)
	}
	a := args{ID: id.String(), Agent: f.agent.String(), Token: f.token.String(), Timeout: 1000, Attempt: "one"}
	for _, tt := range []struct{ attempt, want string }{{"one", "OK"}, {"one", "OK"}, {"two", "NOT_RESERVED"}} {
		a.Attempt = tt.attempt
		if reply, err := f.q.run(t.Context(), sendScript, f.tenant, a); err != nil || !slices.Equal(reply, []string{tt.want}) {
			t.Errorf("send attempt %s = %v, %v, want %s", tt.attempt, reply, err, tt.want)
		}
	}
	f.reserve(f.request("b", 40, r.Quotas...)) // charged only once
	f.settle(id, committed, committed)
	f.reserve(r) // a late repeat must not open the settled call again
	f.settle(id, released, committed)
}

func TestIncompleteRequests(t *testing.T) {
	f := setup(t)
	for name, edit := range map[string]func(*engine.ReserveRequest){
		"no ID":        func(r *engine.ReserveRequest) { r.ID = contracts.ReservationID{} },
		"no audit ID":  func(r *engine.ReserveRequest) { r.AuditID = contracts.AuditID{} },
		"no tenant":    func(r *engine.ReserveRequest) { r.Tenant = contracts.TenantID{} },
		"no agent":     func(r *engine.ReserveRequest) { r.Agent = contracts.AgentID{} },
		"no token":     func(r *engine.ReserveRequest) { r.Token = contracts.TokenID{} },
		"no hold":      func(r *engine.ReserveRequest) { r.Hold = 0 },
		"no connector": func(r *engine.ReserveRequest) { r.Connector = "" },
		"no tool":      func(r *engine.ReserveRequest) { r.Tool = "" },
		"no arguments": func(r *engine.ReserveRequest) { r.ArgsSHA256 = "" },
		"no amount":    func(r *engine.ReserveRequest) { r.Amount = nil },
		"no window":    func(r *engine.ReserveRequest) { r.Quotas[0].WindowSeconds = 0 },
		"huge amount":  func(r *engine.ReserveRequest) { r.Amount, r.Quotas = new(contracts.Cents(maxAmount+1)), nil },
		"negative":     func(r *engine.ReserveRequest) { r.Amount, r.Quotas = new(contracts.Cents(-1)), nil },
	} {
		r := f.request("a", 1, cents("q", 100, time.Hour))
		edit(&r)
		if _, err := f.q.Reserve(t.Context(), r); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if keys := f.keys(t.Context()); len(keys) != 1 {
		t.Errorf("refused requests left keys behind: %v", keys)
	}
}

// TestKeysStayInTheTenant runs a call through every script and checks where it wrote.
func TestKeysStayInTheTenant(t *testing.T) {
	f := setup(t)
	f.run(f.request("a", 1, cents("q", 100, time.Hour), org(calls("o", 5, time.Hour))), inDoubt)
	if _, err := f.q.SetKillSwitch(t.Context(), f.tenant, engine.KillSwitch{Target: engine.TargetTenant(), On: true}, 1); err != nil {
		t.Fatal(err)
	}
	keys := f.keys(t.Context())
	if len(keys) < 8 {
		t.Errorf("found only %v", keys)
	}
	for _, key := range keys {
		if !strings.HasPrefix(key, "ztg:{"+f.tenant.String()+"}:") {
			t.Errorf("key %q is outside the tenant's prefix", key)
		}
	}
	files, err := scriptFiles.ReadDir("scripts")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		src, err := scriptFiles.ReadFile("scripts/" + file.Name())
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(src), "ztg:") {
			t.Errorf("%s names a key without the tenant prefix", file.Name())
		}
	}
}

func TestRedisClock(t *testing.T) {
	f := setup(t)
	f.q.now = nil
	before := time.Now().Add(-time.Minute)
	id := f.reserve(f.request("a", 1))
	f.mustSend(id)
	sent, err := f.rdb.HGet(t.Context(), f.key("res:"+id.String()), "sent").Int64()
	if at := time.UnixMilli(sent); err != nil || at.Before(before) || at.After(time.Now().Add(time.Minute)) {
		t.Errorf("sent at %s, %v", at, err)
	}
}
