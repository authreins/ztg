package redis

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/authreins/ztg/internal/engine"
	"github.com/authreins/ztg/pkg/contracts"
)

const hold = 30 * time.Minute

// ask is a call that a person must approve.
func (f *fixture) ask(args string, quotas ...contracts.Quota) engine.ReserveRequest {
	r := f.request(args, 100, quotas...)
	r.Approval, r.Hold = contracts.NewApprovalID(), hold
	return r
}

func (f *fixture) held(r engine.ReserveRequest, want contracts.ApprovalState) engine.Reserved {
	f.Helper()
	got, err := f.q.Reserve(f.Context(), r)
	if err != nil || got.Approval == nil || got.Approval.State != want {
		f.Fatalf("Reserve = %+v, %v, want approval state %d", got, err, want)
	}
	return got
}

func (f *fixture) decide(id contracts.ApprovalID, approve bool) {
	f.Helper()
	d := engine.Decision{ID: id, Approved: approve}
	if approve {
		d.Permit = []byte(`{"signed":"permit"}`)
	}
	if err := f.q.Decide(f.Context(), f.tenant, d); err != nil {
		f.Fatalf("Decide: %v", err)
	}
}

func (f *fixture) wantState(id contracts.ApprovalID, want contracts.ApprovalState) {
	f.Helper()
	if a, _, err := f.q.Approval(f.Context(), f.tenant, id); err != nil || a.State != want || a.ID != id {
		f.Fatalf("Approval = %+v, %v, want state %d", a, err, want)
	}
}

func TestApprovalFlow(t *testing.T) {
	f := setup(t)
	q := cents("q", 100, time.Hour)
	first := f.ask("a", q)
	got := f.held(first, contracts.ApprovalPending)
	if got.ID != first.ID || got.Approval.ID != first.Approval || !got.Approval.ExpiresAt.Equal(f.clock.Add(hold)) {
		t.Errorf("Reserve = %+v, want the requested IDs and 30 minutes", got)
	}
	if err := f.send(got.ID); !errors.Is(err, engine.ErrNotApproved) {
		t.Fatalf("Send while pending = %v, want ErrNotApproved", err)
	}
	// The agent asks again, now without waiting: it joins the first request, and the
	// budget is not taken twice.
	f.advance(29 * time.Minute)
	again := f.held(f.ask("a", q), contracts.ApprovalPending)
	if again.ID != first.ID || again.Approval.ID != first.Approval {
		t.Errorf("the repeat got %+v, want the first request", again)
	}
	f.wantFull(f.ask("b", q), "q")

	f.decide(first.Approval, true)
	f.decide(first.Approval, false) // a second opinion comes too late
	if _, permit, err := f.q.Approval(t.Context(), f.tenant, first.Approval); err != nil || string(permit) != `{"signed":"permit"}` {
		t.Errorf("permit = %q, %v", permit, err)
	}
	f.held(f.ask("a", q), contracts.ApprovalApproved)

	f.mustSend(first.ID)
	f.wantState(first.Approval, contracts.ApprovalConsumed)
	if err := f.send(first.ID); !errors.Is(err, engine.ErrNotReserved) {
		t.Errorf("second Send = %v, want ErrNotReserved", err)
	}
	_, err := f.q.Reserve(t.Context(), f.ask("a"))
	f.wantConflict(err, first.ID, true)
	f.settle(first.ID, committed, committed)
	// One approval is good for one call. The next one must be approved again.
	next := f.held(f.ask("a"), contracts.ApprovalPending)
	if next.ID == first.ID {
		t.Error("a used approval was offered again")
	}
}

// TestApprovalRace lets many replicas pick up the same approval at once.
func TestApprovalRace(t *testing.T) {
	f := setup(t)
	r := f.ask("a", cents("q", 100, time.Hour))
	f.held(r, contracts.ApprovalPending)
	f.decide(r.Approval, true)
	errs := make(chan error)
	for range 20 {
		go func() {
			again := r
			again.ID, again.Approval = contracts.NewReservationID(), contracts.NewApprovalID()
			got, err := f.q.Reserve(t.Context(), again)
			if err == nil {
				err = f.send(got.ID)
			}
			errs <- err
		}()
	}
	sent := 0
	for range 20 {
		err := <-errs
		_, conflict := errors.AsType[*engine.ConflictError](err)
		if err == nil {
			sent++
		} else if !conflict && !errors.Is(err, engine.ErrNotReserved) {
			t.Error(err)
		}
	}
	if sent != 1 {
		t.Errorf("one approval sent %d calls, want 1", sent)
	}
}

func TestApprovalDenied(t *testing.T) {
	f := setup(t)
	q := cents("q", 100, time.Hour)
	r := f.ask("a", q)
	f.held(r, contracts.ApprovalPending)
	f.decide(r.Approval, false)
	f.decide(r.Approval, true)
	f.wantState(r.Approval, contracts.ApprovalDenied)
	if err := f.send(r.ID); !errors.Is(err, engine.ErrNotReserved) {
		t.Errorf("Send = %v, want ErrNotReserved", err)
	}
	other := f.reserve(f.request("other", 100, q)) // the budget is back
	f.advance(hold - time.Millisecond)
	_, err := f.q.Reserve(t.Context(), f.ask("a"))
	if denied, ok := errors.AsType[*engine.DeniedError](err); !ok || denied.Approval.ID != r.Approval {
		t.Errorf("the same call again = %v, want it denied", err)
	}
	f.held(f.ask("b"), contracts.ApprovalPending) // another call is not affected
	f.advance(time.Millisecond)
	f.held(f.ask("a"), contracts.ApprovalPending) // the answer is no longer valid
	f.settle(other, released, released)
}

func TestApprovalExpires(t *testing.T) {
	for name, approve := range map[string]bool{"pending": false, "approved": true} {
		t.Run(name, func(t *testing.T) {
			f := setup(t)
			q := cents("q", 100, time.Hour)
			ask := func() engine.ReserveRequest {
				t.Helper()
				r := f.ask("a", q)
				f.held(r, contracts.ApprovalPending)
				if approve {
					f.decide(r.Approval, true)
				}
				f.advance(hold)
				return r
			}
			// It ends on whatever touches it first: sending, a late answer, asking again
			// or the sweep.
			r := ask()
			if err := f.send(r.ID); !errors.Is(err, engine.ErrNotReserved) {
				t.Errorf("Send = %v, want ErrNotReserved", err)
			}
			f.wantState(r.Approval, contracts.ApprovalExpired)
			if !approve {
				r = ask()
				f.decide(r.Approval, true)
				f.wantState(r.Approval, contracts.ApprovalExpired)
			}
			r = ask()
			next := f.ask("a", q)
			if got := f.held(next, contracts.ApprovalPending); got.ID != next.ID {
				t.Error("an expired request was joined")
			}
			f.wantState(r.Approval, contracts.ApprovalExpired)
			if approve { // but nobody came back for it
				f.decide(next.Approval, true)
			}
			f.advance(hold)
			if swept, err := f.q.Sweep(t.Context(), f.tenant); err != nil || !slices.Equal(swept, []Swept{{next.ID, released}}) {
				t.Errorf("Sweep = %v, %v", swept, err)
			}
			f.wantState(next.Approval, contracts.ApprovalExpired)
			f.reserve(f.request("b", 100, q)) // the budget is back
		})
	}
	f := setup(t)
	f.wantState(contracts.NewApprovalID(), contracts.ApprovalExpired) // such as after Redis lost it
}

func TestApprovalJoinsNewQuotas(t *testing.T) {
	f := setup(t)
	old, added := cents("old", 100, time.Hour), cents("added", 100, time.Hour)
	r := f.ask("a", old)
	f.held(r, contracts.ApprovalPending)
	used := f.reserve(f.request("b", 1, added))
	f.wantFull(f.ask("a", old, added), "added")
	f.settle(used, released, released)
	f.held(f.ask("a", old, added), contracts.ApprovalPending)
	f.wantFull(f.request("c", 1, old, added), "old", "added")
	f.decide(r.Approval, false)
	f.reserve(f.request("c", 100, old, added))
}

func TestKillSwitchEndsWaitingCalls(t *testing.T) {
	f := setup(t)
	q := org(cents("q", 1000, time.Hour))
	mine, other, sent, doubt := f.ask("a", q), f.ask("b", q), f.reserve(f.request("c", 100, q)), f.run(f.request("d", 100, q), inDoubt)
	other.Agent, other.Token = contracts.NewAgentID(), contracts.NewTokenID()
	for _, r := range []engine.ReserveRequest{mine, other} {
		f.held(r, contracts.ApprovalPending)
	}
	f.decide(mine.Approval, true)
	f.mustSend(sent)
	version := int64(0)
	kill := func(target engine.Target, on bool, want ...Swept) {
		t.Helper()
		version++
		if got, err := f.q.SetKillSwitch(t.Context(), f.tenant, engine.KillSwitch{Target: target, On: on}, version); err != nil || !slices.Equal(got, want) {
			t.Errorf("SetKillSwitch = %v, %v, want %v", got, err, want)
		}
	}
	kill(engine.TargetAgent(contracts.NewAgentID()), true)
	kill(engine.TargetAgent(f.agent), true, Swept{mine.ID, released})
	f.wantState(mine.Approval, contracts.ApprovalExpired)
	f.wantState(other.Approval, contracts.ApprovalPending)
	kill(engine.TargetAgent(f.agent), false)
	// The approval from before the switch is worthless now.
	if err := f.send(mine.ID); !errors.Is(err, engine.ErrNotReserved) {
		t.Errorf("Send = %v, want ErrNotReserved", err)
	}
	kill(engine.TargetToken(other.Agent, other.Token), true, Swept{other.ID, released})
	f.wantState(other.Approval, contracts.ApprovalExpired)
	f.settle(sent, committed, committed) // was on its way already
	f.settle(doubt, released, inDoubt)
	last := f.reserve(f.request("e", 800, q))
	kill(engine.TargetTenant(), true, Swept{last, released})
}

func TestAwaitApproval(t *testing.T) {
	for name, tt := range map[string]struct {
		poll time.Duration
		act  func(f *fixture, id contracts.ApprovalID)
		want contracts.ApprovalState
	}{
		"approved": {time.Hour, func(f *fixture, id contracts.ApprovalID) { f.decide(id, true) }, contracts.ApprovalApproved},
		"denied":   {time.Hour, func(f *fixture, id contracts.ApprovalID) { f.decide(id, false) }, contracts.ApprovalDenied},
		"kill-switch": {time.Hour, func(f *fixture, _ contracts.ApprovalID) {
			if _, err := f.q.SetKillSwitch(f.Context(), f.tenant, engine.KillSwitch{Target: engine.TargetTenant(), On: true}, 1); err != nil {
				f.Error(err)
			}
		}, contracts.ApprovalExpired},
		"message lost": {20 * time.Millisecond, func(f *fixture, id contracts.ApprovalID) {
			if err := f.rdb.HSet(f.Context(), f.key("hitl_state:"+id.String()), "state", "DENIED").Err(); err != nil {
				f.Error(err)
			}
		}, contracts.ApprovalDenied},
	} {
		t.Run(name, func(t *testing.T) {
			f := setup(t)
			f.q.poll = tt.poll
			r := f.ask("a")
			f.held(r, contracts.ApprovalPending)
			var wg sync.WaitGroup
			defer wg.Wait()
			wg.Go(func() {
				// Wait until the call listens, so the answer must wake it.
				for f.Context().Err() == nil && f.rdb.PubSubNumSub(f.Context(), f.key("hitl:"+r.Approval.String())).Val()[f.key("hitl:"+r.Approval.String())] == 0 {
					time.Sleep(time.Millisecond)
				}
				time.Sleep(20 * time.Millisecond) // and has seen that it is still pending
				tt.act(f, r.Approval)
			})
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if a, _, err := f.q.AwaitApproval(ctx, f.tenant, r.Approval); err != nil || a.State != tt.want {
				t.Errorf("AwaitApproval = %+v, %v, want state %d", a, err, tt.want)
			}
		})
	}
	t.Run("nobody answers", func(t *testing.T) {
		f := setup(t)
		r := f.ask("a", cents("q", 100, time.Hour))
		f.held(r, contracts.ApprovalPending)
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		if _, _, err := f.q.AwaitApproval(ctx, f.tenant, r.Approval); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("AwaitApproval = %v, want the deadline", err)
		}
		f.wantState(r.Approval, contracts.ApprovalPending)
		f.wantFull(f.request("b", 1, cents("q", 100, time.Hour)), "q")
	})
}

func TestDecideRefusesIncomplete(t *testing.T) {
	f := setup(t)
	r := f.ask("a")
	f.held(r, contracts.ApprovalPending)
	for name, d := range map[string]engine.Decision{"no permit": {ID: r.Approval, Approved: true}, "no ID": {}} {
		if err := f.q.Decide(t.Context(), f.tenant, d); err == nil || errors.Is(err, engine.ErrCoordUnavailable) {
			t.Errorf("%s: Decide = %v, want it refused before Redis", name, err)
		}
	}
	f.wantState(r.Approval, contracts.ApprovalPending)
	if err := f.rdb.Del(t.Context(), f.key("coord:ready")).Err(); err != nil {
		t.Fatal(err)
	}
	if err := f.q.Decide(t.Context(), f.tenant, engine.Decision{ID: r.Approval}); !errors.Is(err, engine.ErrCoordUninitialized) {
		t.Errorf("Decide = %v, want ErrCoordUninitialized", err)
	}
}
