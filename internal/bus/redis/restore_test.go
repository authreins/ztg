package redis

import (
	"context"
	"errors"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/authreins/ztg/internal/engine"
	"github.com/authreins/ztg/pkg/contracts"
)

// past is what Postgres knows about a call that was sent just now.
func (f *fixture) past(r engine.ReserveRequest, state contracts.ReservationState) engine.PastCall {
	quotas := map[string]int64{}
	for _, q := range r.Quotas {
		scope := "agent:"
		if q.Scope == contracts.QuotaScopeOrg {
			scope = "org:"
		}
		quotas[scope+q.ID] = q.WindowSeconds
	}
	return engine.PastCall{
		ID: r.ID, AuditID: r.AuditID, Agent: r.Agent, Connector: r.Connector, Tool: r.Tool, ArgsSHA256: r.ArgsSHA256,
		Write: r.Write, Amount: r.Amount, Quotas: quotas, State: state, SentAt: f.q.now(),
	}
}

func (f *fixture) lose() {
	f.Helper()
	if err := f.rdb.Del(f.Context(), f.keys(f.Context())...).Err(); err != nil {
		f.Fatal(err)
	}
}

func (f *fixture) restore(calls ...engine.PastCall) {
	f.Helper()
	if err := f.q.Restore(f.Context(), f.tenant, func(context.Context) ([]engine.PastCall, error) { return calls, nil }); err != nil {
		f.Fatal(err)
	}
	if ready, err := f.q.Ready(f.Context(), f.tenant); err != nil || !ready {
		f.Fatalf("Ready = %t, %v after the restore", ready, err)
	}
}

// buckets returns everything that the tenant's quotas hold.
func (f *fixture) buckets() map[string]string {
	f.Helper()
	out := map[string]string{}
	for _, key := range f.keys(f.Context()) {
		if !strings.Contains(key, ":quota:") {
			continue
		}
		if strings.HasSuffix(key, ":cents") {
			for field, v := range f.rdb.HGetAll(f.Context(), key).Val() {
				out[key+" "+field] = v
			}
			continue
		}
		for _, z := range f.rdb.ZRangeWithScores(f.Context(), key, 0, -1).Val() {
			out[key+" "+z.Member.(string)] = time.UnixMilli(int64(z.Score)).UTC().String()
		}
	}
	return out
}

// TestRestoredQuotas makes calls, loses them and restores them. The quotas must hold exactly
// what they held before.
func TestRestoredQuotas(t *testing.T) {
	f := setup(t)
	day, hour := org(cents("day", 1000, 24*time.Hour)), calls("hour", 3, time.Hour)
	var past []engine.PastCall
	call := func(name string, amount contracts.Cents, state contracts.ReservationState, quotas ...contracts.Quota) contracts.ReservationID {
		t.Helper()
		r := f.request(name, amount, quotas...)
		past = append(past, f.past(r, state))
		return f.run(r, state)
	}
	call("a", 300, committed, day, hour)
	f.advance(30 * time.Minute)
	call("b", 0, committed, day, hour)
	doubt := call("c", 200, inDoubt, day, hour)
	before := f.buckets()
	if len(before) < 8 {
		t.Fatalf("the quotas hold only %v", before)
	}

	f.lose()
	f.restore(past...)
	if after := f.buckets(); !maps.Equal(after, before) {
		t.Fatalf("restored\n%v\nwant\n%v", after, before)
	}
	// Two replicas may restore at once, or the marker alone got lost.
	if err := f.rdb.Del(t.Context(), f.key("coord:ready")).Err(); err != nil {
		t.Fatal(err)
	}
	f.restore(past...)
	if after := f.buckets(); !maps.Equal(after, before) {
		t.Errorf("restored twice\n%v\nwant\n%v", after, before)
	}

	// The call in doubt blocks an identical one, even one that would be safe to repeat. A call
	// that succeeded may be made again.
	again := f.request("c", 0)
	again.RetrySafe = true
	_, err := f.q.Reserve(t.Context(), again)
	f.wantConflict(err, doubt, false)
	f.run(f.request("b", 0), committed)

	f.wantFull(f.request("d", 1, hour), "hour")
	f.wantFull(f.request("d", 501, day), "day")
	f.advance(31 * time.Minute) // the first call leaves the hour, but not the day
	f.wantFull(f.request("d", 501, day), "day")
	f.reserve(f.request("d", 500, day, hour))
	f.wantFull(f.request("e", 0, hour), "hour")

	if err := f.q.Reconcile(t.Context(), f.tenant, doubt, false); err != nil {
		t.Fatal(err)
	}
	f.reserve(f.request("c", 200, day))
	f.wantFull(f.request("f", 1, day), "day")
}

// TestRestoredCallIsForgotten checks that a restored call in doubt ends when the original
// would have.
func TestRestoredCallIsForgotten(t *testing.T) {
	f := setup(t)
	week := cents("week", 100, 7*24*time.Hour)
	short, long := f.request("a", 100), f.request("b", 100, week)
	past := []engine.PastCall{f.past(short, inDoubt), f.past(long, inDoubt)}
	f.advance(23 * time.Hour)
	f.lose()
	f.restore(past...)
	for key, want := range map[string]time.Duration{
		"res:" + short.ID.String(): time.Hour, "same:" + fingerprint(short): time.Hour,
		"res:" + long.ID.String(): 6*24*time.Hour + time.Hour, "same:" + fingerprint(long): 6*24*time.Hour + time.Hour,
		"quota:agent:" + f.agent.String() + ":week": 6*24*time.Hour + time.Hour, "quota:agent:" + f.agent.String() + ":week:cents": 6*24*time.Hour + time.Hour,
	} {
		if got := f.rdb.PTTL(t.Context(), f.key(key)).Val(); (got - want).Abs() > time.Minute {
			t.Errorf("%s is kept for %s, want %s", key, got, want)
		}
	}

	f.lose()
	f.advance(7 * 24 * time.Hour)
	f.restore(past...)
	if keys := f.keys(t.Context()); len(keys) != 1 {
		t.Errorf("calls that no longer count left %v", keys)
	}
}

// TestRestoreKeepsNewerState loses only the ready marker. What Redis still knows is newer than
// what Postgres does.
func TestRestoreKeepsNewerState(t *testing.T) {
	f := setup(t)
	r := f.request("a", 1)
	past := f.past(r, inDoubt)
	f.run(r, committed)
	if err := f.rdb.Del(t.Context(), f.key("coord:ready")).Err(); err != nil {
		t.Fatal(err)
	}
	f.restore(past)
	if got, err := f.q.States(t.Context(), f.tenant, []contracts.ReservationID{r.ID}); err != nil || got[r.ID] != committed {
		t.Errorf("state = %v, %v, want it to stay committed", got, err)
	}
}

func TestReadsDoNotBlockAfterRestore(t *testing.T) {
	f := setup(t)
	r := f.request("a", 1)
	r.Write = false
	past := f.past(r, inDoubt)
	f.lose()
	f.restore(past)
	f.reserve(f.request("a", 1))
}

// TestRestoreIsInterrupted loses the data again while a restore is running. The tenant must
// not count as restored then.
func TestRestoreIsInterrupted(t *testing.T) {
	f := setup(t)
	f.lose()
	past := f.past(f.request("a", 1), inDoubt)
	err := f.q.Restore(t.Context(), f.tenant, func(context.Context) ([]engine.PastCall, error) {
		f.lose()
		return []engine.PastCall{past}, nil
	})
	if !errors.Is(err, engine.ErrCoordUninitialized) {
		t.Errorf("Restore = %v, want ErrCoordUninitialized", err)
	}
	boom := errors.New("Postgres is down")
	if err := f.q.Restore(t.Context(), f.tenant, func(context.Context) ([]engine.PastCall, error) { return nil, boom }); !errors.Is(err, boom) {
		t.Errorf("Restore = %v, want the cause", err)
	}
	if ready, err := f.q.Ready(t.Context(), f.tenant); err != nil || ready {
		t.Errorf("Ready = %t, %v, want false", ready, err)
	}

	// Another replica finished first, and the tenant works again. The slower one changes nothing.
	other := f.request("b", 1)
	if err := f.q.Restore(t.Context(), f.tenant, func(context.Context) ([]engine.PastCall, error) {
		f.restore()
		f.run(other, committed)
		return []engine.PastCall{past}, nil
	}); err != nil {
		t.Error(err)
	}
	if n := f.rdb.Exists(t.Context(), f.key("res:"+past.ID.String())).Val(); n != 0 {
		t.Error("the slower restore still added a call")
	}
}

func TestRestoreManyCalls(t *testing.T) {
	f := setup(t)
	q := calls("q", 1000, time.Hour)
	var past []engine.PastCall
	for range 450 {
		past = append(past, f.past(f.request("a", 1, q), committed))
	}
	f.lose()
	f.restore(past...)
	if n := f.rdb.ZCard(t.Context(), f.key("quota:agent:"+f.agent.String()+":q")).Val(); n != 450 {
		t.Errorf("restored %d calls, want 450", n)
	}
	bad := f.past(f.request("a", 1), committed)
	bad.Quotas = map[string]int64{"team:x": 60}
	if err := f.q.Restore(t.Context(), f.tenant, func(context.Context) ([]engine.PastCall, error) { return []engine.PastCall{bad}, nil }); err == nil {
		t.Error("an unknown kind of quota was ignored")
	}
}

// TestSettleWaitsForRestore makes sure that a settled call cannot be restored as one in doubt.
func TestSettleWaitsForRestore(t *testing.T) {
	f := setup(t)
	id := f.run(f.request("a", 1), inDoubt)
	f.lose()
	if _, err := f.q.Settle(t.Context(), f.tenant, id, committed); !errors.Is(err, engine.ErrCoordUninitialized) {
		t.Errorf("Settle = %v, want ErrCoordUninitialized", err)
	}
	if err := f.q.Reconcile(t.Context(), f.tenant, id, false); !errors.Is(err, engine.ErrCoordUninitialized) {
		t.Errorf("Reconcile = %v, want ErrCoordUninitialized", err)
	}
}

func TestStates(t *testing.T) {
	f := setup(t)
	waiting := f.reserve(f.request("a", 1))
	done, doubt := f.run(f.request("b", 1), committed), f.run(f.request("c", 1), inDoubt)
	got, err := f.q.States(t.Context(), f.tenant, []contracts.ReservationID{waiting, done, contracts.NewReservationID(), doubt})
	if want := map[contracts.ReservationID]contracts.ReservationState{waiting: contracts.StateReserved, done: committed, doubt: inDoubt}; err != nil || !maps.Equal(got, want) {
		t.Errorf("States = %v, %v, want %v", got, err, want)
	}
	if got, err := f.q.States(t.Context(), f.tenant, nil); err != nil || len(got) != 0 {
		t.Errorf("States of nothing = %v, %v", got, err)
	}
}
