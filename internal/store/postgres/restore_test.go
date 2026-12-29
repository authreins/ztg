package postgres

import (
	"crypto/ed25519"
	"errors"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/authreins/ztg/internal/engine"
	"github.com/authreins/ztg/internal/policy"
	"github.com/authreins/ztg/pkg/contracts"
)

func TestTenants(t *testing.T) {
	s, r := openStore(t), openRelay(t)
	var want []contracts.TenantID
	for range 3 {
		id, ctx := newTenant(t, s)
		for range 3 {
			if _, err := publish(ctx, s, id); err != nil {
				t.Fatal(err)
			}
		}
		want = append(want, id)
	}
	idle, _ := newTenant(t, s)
	got, err := r.Tenants(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range want {
		if n := len(slices.DeleteFunc(slices.Clone(got), func(g contracts.TenantID) bool { return g != id })); n != 1 {
			t.Errorf("tenant %s is listed %d times", id, n)
		}
	}
	if slices.Contains(got, idle) {
		t.Error("a tenant that never published anything is listed")
	}
}

func TestActivePolicy(t *testing.T) {
	s := openStore(t)
	id, ctx := newTenant(t, s)
	if _, err := s.ActivePolicy(ctx); !errors.Is(err, ErrNoPolicy) {
		t.Errorf("ActivePolicy = %v, want ErrNoPolicy", err)
	}
	for range 2 {
		if _, err := publish(ctx, s, id); err != nil {
			t.Fatal(err)
		}
	}
	b, err := s.ActivePolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := policy.Open(testKey.Public().(ed25519.PublicKey), b); err != nil || p.TenantID != id || p.Version != 2 {
		t.Errorf("policy = version %d of %s, %v", p.Version, p.TenantID, err)
	}
}

// TestSwitches checks that a restored switch has the version that its event had.
func TestSwitches(t *testing.T) {
	a := newApprovalTenant(t)
	token, old := engine.TargetToken(a.agent, contracts.NewTokenID()), engine.TargetToken(a.agent, contracts.NewTokenID())
	for _, k := range []engine.KillSwitch{
		{Target: engine.TargetTenant(), On: true}, {Target: engine.TargetAgent(a.agent), On: true}, {Target: old, On: true},
		{Target: engine.TargetTenant(), On: false}, {Target: token, On: true}, {Target: engine.TargetTenant(), On: true},
		{Target: engine.TargetAgent(a.agent), On: false}, {Target: engine.TargetAgent(a.agent), On: false},
	} {
		if err := a.s.SetKillSwitch(a.ctx, k, contracts.UserID{}, ""); err != nil {
			t.Fatal(err)
		}
	}
	admin := connectAs(t, testURL)
	if _, err := admin.Exec(t.Context(), "UPDATE revocations SET created_at = now() - interval '92 days' WHERE tenant_id = $1 AND (token_id = $2 OR scope = 'agent')", a.id, old.Token.String()); err != nil {
		t.Fatal(err)
	}
	ids := queryStrings(t, admin, "SELECT id::text FROM outbox_events WHERE tenant_id = $1 ORDER BY id", a.id)
	version := func(i int) int64 {
		n, err := strconv.ParseInt(ids[i], 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	want := []engine.SwitchChange{
		{KillSwitch: engine.KillSwitch{Target: token, On: true}, Version: version(4)},
		{KillSwitch: engine.KillSwitch{Target: engine.TargetTenant(), On: true}, Version: version(5)},
		{KillSwitch: engine.KillSwitch{Target: engine.TargetAgent(a.agent)}, Version: version(6)},
	}
	if got, err := a.s.Switches(a.ctx); err != nil || !slices.Equal(got, want) {
		t.Errorf("Switches = %+v, %v, want %+v", got, err, want)
	}
	_, stranger := newTenant(t, a.s)
	if got, err := a.s.Switches(stranger); err != nil || len(got) != 0 {
		t.Errorf("another tenant sees %+v, %v", got, err)
	}
}

func TestSettleReservation(t *testing.T) {
	const (
		committed, released = contracts.StateCommitted, contracts.StateReleased
		inDoubt             = contracts.StateInDoubt
	)
	a := newApprovalTenant(t)
	state := func(e contracts.AuditEvent) string {
		return queryStrings(t, connectAs(t, testURL), "SELECT state || CASE WHEN sent_at IS NULL THEN '' ELSE ' sent' END FROM quota_reservations WHERE tenant_id = $1 AND id = $2", a.id, e.Reservation.ID)[0]
	}
	for name, tt := range map[string]struct {
		approved bool
		done     contracts.ReservationState // what an audit event has told
		to       contracts.ReservationState
		want     string
		ticket   string
	}{
		"released while waiting":  {to: released, want: "RELEASED", ticket: "EXPIRED"},
		"released after approval": {approved: true, to: released, want: "RELEASED", ticket: "EXPIRED"},
		"sent":                    {approved: true, to: committed, want: "COMMITTED sent", ticket: "CONSUMED"},
		"in doubt":                {approved: true, to: inDoubt, want: "IN_DOUBT sent", ticket: "CONSUMED"},
		"the event was faster":    {approved: true, done: committed, to: released, want: "COMMITTED sent", ticket: "CONSUMED"},
	} {
		t.Run(name, func(t *testing.T) {
			e, other := a.ask(time.Hour), a.ask(time.Hour)
			a.save(e)
			a.save(other)
			if tt.approved {
				if err := a.s.DecideApproval(a.ctx, a.keys.HITL, e.Approval.ID, a.user, true); err != nil {
					t.Fatal(err)
				}
			}
			if tt.done != 0 {
				r := *e.Reservation
				r.State, r.SentAt = tt.done, new(now)
				later := e
				later.Reservation = &r
				a.report(later, contracts.ApprovalConsumed)
			}
			_, stranger := newTenant(t, a.s)
			if err := a.s.SettleReservation(stranger, other.Reservation.ID, tt.to); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				if err := a.s.SettleReservation(a.ctx, e.Reservation.ID, tt.to); err != nil {
					t.Fatal(err)
				}
			}
			if got := state(e); got != tt.want {
				t.Errorf("reservation = %s, want %s", got, tt.want)
			}
			a.wantStatus(e.Approval.ID, tt.ticket)
			if got := state(other); got != "RESERVED" {
				t.Errorf("another reservation = %s", got)
			}
			a.wantStatus(other.Approval.ID, "PENDING")
		})
	}
	if err := a.s.SettleReservation(a.ctx, contracts.NewReservationID(), contracts.StateReserved); err == nil {
		t.Error("settled as reserved")
	}
}

func TestOpenReservations(t *testing.T) {
	a := newApprovalTenant(t)
	waiting, sent, done := a.ask(time.Hour), a.ask(time.Hour), a.ask(time.Hour)
	sent.Reservation.SentAt = new(now)
	done.Reservation.State = contracts.StateReleased
	for _, e := range []contracts.AuditEvent{waiting, sent, done} {
		a.save(e)
	}
	got, err := a.s.OpenReservations(a.ctx, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].ID != waiting.Reservation.ID || got[0].Sent || got[1].ID != sent.Reservation.ID || !got[1].Sent || time.Since(got[0].Created).Abs() > time.Minute {
		t.Errorf("open = %+v", got)
	}
	if got, err := a.s.OpenReservations(a.ctx, time.Now().Add(-time.Minute)); err != nil || len(got) != 0 {
		t.Errorf("open for a minute = %+v, %v, want none", got, err)
	}
}

func TestPastCalls(t *testing.T) {
	a := newApprovalTenant(t)
	const day = 24 * time.Hour
	save := func(state contracts.ReservationState, ago time.Duration, quotas map[string]int64) contracts.AuditEvent {
		e := a.ask(time.Hour)
		e.Approval = nil
		e.Reservation.State, e.Reservation.Quotas, e.Reservation.Write = state, quotas, true
		e.Reservation.Amount = new(contracts.Cents(700))
		if ago != 0 {
			e.Reservation.SentAt = new(time.Now().Add(-ago).UTC().Truncate(time.Microsecond))
		}
		a.save(e)
		return e
	}
	week := map[string]int64{"org:p/week": 7 * 86400, "agent:p/hour": 3600}
	hour := map[string]int64{"agent:p/hour": 3600}
	want := []contracts.AuditEvent{
		save(contracts.StateCommitted, 6*day, week), save(contracts.StateInDoubt, 5*day, week),
		save(contracts.StateInDoubt, 23*time.Hour, nil), save(contracts.StateCommitted, 59*time.Minute, hour),
	}
	save(contracts.StateCommitted, 8*day, week)
	save(contracts.StateInDoubt, 8*day, week)
	save(contracts.StateInDoubt, 25*time.Hour, hour)
	save(contracts.StateCommitted, 61*time.Minute, hour)
	save(contracts.StateCommitted, time.Minute, nil)
	save(contracts.StateReserved, 0, week)
	save(contracts.StateReserved, time.Minute, week)
	save(contracts.StateReleased, time.Minute, week)

	got, err := a.s.PastCalls(a.ctx)
	if err != nil || len(got) != len(want) {
		t.Fatalf("PastCalls = %d calls, %v, want %d", len(got), err, len(want))
	}
	for i, c := range got {
		w := want[i]
		if c.ID != w.Reservation.ID || c.AuditID != w.Reservation.AuditID || c.Agent != a.agent || c.Connector != "stripe-api" || c.Tool != "refund" ||
			c.ArgsSHA256 != sha || !c.Write || *c.Amount != 700 || c.State != w.Reservation.State || !c.SentAt.Equal(*w.Reservation.SentAt) || len(c.Quotas) != len(w.Reservation.Quotas) {
			t.Errorf("call %d = %+v, want %+v", i, c, w.Reservation)
		}
	}
}

func TestRecentCallers(t *testing.T) {
	a := newApprovalTenant(t)
	call := func(ago time.Duration, human string) {
		e := a.ask(time.Hour)
		e.Approval, e.Reservation = nil, nil
		e.OccurredAt, e.HumanSub = time.Now().Add(-ago).UTC(), human
		a.save(e)
	}
	call(time.Minute, "")
	call(2*time.Minute, "")
	call(time.Minute, "ann")
	call(31*time.Minute, "bob")
	got, err := a.s.RecentCallers(a.ctx, time.Now().Add(-30*time.Minute))
	slices.SortFunc(got, func(x, y Caller) int { return len(x.Human) - len(y.Human) })
	if err != nil || !slices.Equal(got, []Caller{{Agent: a.agent}, {Agent: a.agent, Human: "ann"}}) {
		t.Errorf("RecentCallers = %+v, %v", got, err)
	}
}
