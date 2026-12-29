package postgres

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/authreins/ztg/internal/audit"
	"github.com/authreins/ztg/internal/auth"
	"github.com/authreins/ztg/internal/engine"
	"github.com/authreins/ztg/pkg/contracts"
)

const sha = "00000000000000000000000000000000000000000000000000000000000000ab"

// approvalTenant is a tenant with one agent and one user.
type approvalTenant struct {
	*testing.T
	s     *Store
	ctx   context.Context
	id    contracts.TenantID
	agent contracts.AgentID
	user  contracts.UserID
	keys  auth.Keys
}

func newApprovalTenant(t *testing.T) *approvalTenant {
	t.Helper()
	s := openStore(t)
	a := &approvalTenant{T: t, s: s, agent: contracts.NewAgentID(), user: contracts.NewUserID()}
	a.id, a.ctx = newTenant(t, s)
	admin := connectAs(t, testURL)
	if _, err := admin.Exec(t.Context(), `INSERT INTO agents (tenant_id, id, slug, name, caller_mode) VALUES ($1, $2, 'a', 'a', 'autonomous')`, a.id, a.agent); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(t.Context(), `INSERT INTO users (tenant_id, id, email, role) VALUES ($1, $2, 'a@example.com', 'approver')`, a.id, a.user); err != nil {
		t.Fatal(err)
	}
	var err error
	if a.keys, err = auth.DeriveKeys(bytes.Repeat([]byte{7}, 32)); err != nil {
		t.Fatal(err)
	}
	return a
}

// ask is the event of a call that waits for approval.
func (a *approvalTenant) ask(expires time.Duration) contracts.AuditEvent {
	id := contracts.NewAuditID()
	return contracts.AuditEvent{
		ID: id, TenantID: a.id, AgentID: a.agent, Trigger: contracts.TriggerCron, Connector: "stripe-api", Tool: "refund", ArgsSHA256: sha, OccurredAt: now,
		RedactedArgs: json.RawMessage(`{"amount":5}`),
		Reservation:  &contracts.Reservation{ID: contracts.NewReservationID(), AuditID: id, State: contracts.StateReserved},
		Approval:     &contracts.Approval{ID: contracts.NewApprovalID(), State: contracts.ApprovalPending, ExpiresAt: time.Now().Add(expires).UTC().Truncate(time.Millisecond)},
	}
}

func (a *approvalTenant) save(e contracts.AuditEvent) {
	a.Helper()
	if err := a.s.AppendAudit(a.ctx, testKey, "kid-1", e); err != nil {
		a.Fatal(err)
	}
}

// report saves a later event about the same approval.
func (a *approvalTenant) report(e contracts.AuditEvent, state contracts.ApprovalState) {
	a.Helper()
	approval := *e.Approval
	approval.State = state
	e.ID, e.Approval = contracts.NewAuditID(), &approval
	a.save(e)
}

func (a *approvalTenant) wantStatus(id contracts.ApprovalID, want ...string) {
	a.Helper()
	if got := queryStrings(a.T, connectAs(a.T, testURL), "SELECT status FROM hitl_tickets WHERE tenant_id = $1 AND id = $2", a.id, id); !slices.Equal(got, want) {
		a.Errorf("status = %v, want %v", got, want)
	}
}

func (a *approvalTenant) queued(topic string) []string {
	a.Helper()
	return queryStrings(a.T, connectAs(a.T, testURL), "SELECT convert_from(payload, 'UTF8') FROM outbox_events WHERE tenant_id = $1 AND topic = $2 ORDER BY id", a.id, topic)
}

func TestTicketFromAudit(t *testing.T) {
	a := newApprovalTenant(t)
	e := a.ask(time.Hour)
	a.save(e)
	a.save(e)
	a.report(e, contracts.ApprovalPending) // the agent asked again
	var n int
	if err := connectAs(t, testURL).QueryRow(t.Context(), `SELECT count(*) FROM hitl_tickets WHERE tenant_id = $1 AND id = $2 AND agent_id = $3 AND connector = 'stripe-api'
		AND tool_name = 'refund' AND args_sha256 = $4 AND redacted_args = '{"amount":5}' AND reservation_id = $5 AND expires_at = $6 AND decided_by IS NULL`,
		a.id, e.Approval.ID, a.agent, sha, e.Reservation.ID, e.Approval.ExpiresAt).Scan(&n); err != nil || n != 1 {
		t.Errorf("%d matching tickets, %v, want 1", n, err)
	}
	// The runtime can end a ticket but never answer it.
	for _, state := range []contracts.ApprovalState{contracts.ApprovalApproved, contracts.ApprovalDenied, contracts.ApprovalConsumed} {
		a.report(e, state)
		a.wantStatus(e.Approval.ID, "PENDING")
	}
	a.report(e, contracts.ApprovalExpired)
	a.wantStatus(e.Approval.ID, "EXPIRED")

	gone := a.ask(time.Hour)
	gone.AgentID = contracts.NewAgentID() // deleted while the event was on its way
	a.save(gone)
	a.wantStatus(gone.Approval.ID)

	broken := a.ask(time.Hour)
	broken.Reservation = nil
	if err := a.s.AppendAudit(a.ctx, testKey, "kid-1", broken); err == nil {
		t.Error("an approval without a reservation was accepted")
	}
	if rows, err := a.s.AuditRows(a.ctx, 0, 100); err != nil || len(rows) != 7 {
		t.Errorf("%d audit rows, %v, want 7", len(rows), err)
	}
}

// TestNULInACall covers a character that Postgres cannot store, but an agent can send.
func TestNULInACall(t *testing.T) {
	a := newApprovalTenant(t)
	args, err := audit.Redact(map[string]any{"a\x00b": "x\x00y", "list": []any{"\x00"}, "password\x00": "x"})
	if err != nil {
		t.Fatal(err)
	}
	e := a.ask(time.Hour)
	e.OccurredAt = time.Now()
	e.RedactedArgs, e.Tool, e.Connector, e.HumanSub = args, "to\x00ol", "conn\x00", "ann\x00"
	a.save(e)
	a.wantStatus(e.Approval.ID, "PENDING")
	if callers, err := a.s.RecentCallers(a.ctx, time.Now().Add(-time.Hour)); err != nil || len(callers) != 1 {
		t.Errorf("recent callers = %v, %v, want one", callers, err)
	}
	if !json.Valid(args) {
		t.Errorf("args = %s", args)
	}
}

func TestDecideApproval(t *testing.T) {
	a := newApprovalTenant(t)
	e := a.ask(time.Hour)
	a.save(e)
	_, otherCtx := newTenant(t, a.s)
	if _, err := a.s.DecideApproval(otherCtx, a.keys, e.Approval.ID, a.user, true); !errors.Is(err, ErrNotPending) {
		t.Errorf("another tenant's answer = %v, want ErrNotPending", err)
	}
	if _, err := a.s.DecideApproval(a.ctx, a.keys, e.Approval.ID, contracts.NewUserID(), true); err == nil {
		t.Error("an unknown user's answer was accepted")
	}
	a.wantStatus(e.Approval.ID, "PENDING")

	errs := make([]error, 8)
	var wg sync.WaitGroup
	for i := range errs {
		wg.Go(func() { _, errs[i] = a.s.DecideApproval(a.ctx, a.keys, e.Approval.ID, a.user, true) })
	}
	wg.Wait()
	won := 0
	for _, err := range errs {
		if err == nil {
			won++
		} else if !errors.Is(err, ErrNotPending) {
			t.Error(err)
		}
	}
	if won != 1 {
		t.Errorf("%d answers counted, want 1", won)
	}
	a.wantStatus(e.Approval.ID, "APPROVED")
	queued := a.queued(engine.TopicApproval)
	if len(queued) != 1 {
		t.Fatalf("queued %v, want one event", queued)
	}
	var d engine.Decision
	if err := json.Unmarshal([]byte(queued[0]), &d); err != nil || d.ID != e.Approval.ID || !d.Approved {
		t.Errorf("queued %+v, %v", d, err)
	}
	call := auth.Permit{
		Tenant: a.id, Approval: e.Approval.ID, Reservation: e.Reservation.ID, Agent: a.agent, Connector: "stripe-api", Tool: "refund", ArgsSHA256: sha,
	}
	if err := auth.VerifyPermit(a.keys.HITL.Public(), d.Permit, call, e.Approval.ExpiresAt.Add(-1)); err != nil {
		t.Errorf("the permit does not fit the call: %v", err)
	}
	if err := auth.VerifyPermit(a.keys.HITL.Public(), d.Permit, call, e.Approval.ExpiresAt); err == nil {
		t.Error("the permit outlives the request")
	}
	a.report(e, contracts.ApprovalDenied) // the runtime cannot overrule a person
	a.wantStatus(e.Approval.ID, "APPROVED")
	a.report(e, contracts.ApprovalConsumed)
	a.wantStatus(e.Approval.ID, "CONSUMED")
	a.report(e, contracts.ApprovalExpired)
	a.wantStatus(e.Approval.ID, "CONSUMED")

	denied, late := a.ask(time.Hour), a.ask(-time.Second)
	a.save(denied)
	a.save(late)
	if _, err := a.s.DecideApproval(a.ctx, a.keys, late.Approval.ID, a.user, true); !errors.Is(err, ErrNotPending) {
		t.Errorf("an answer after the deadline = %v, want ErrNotPending", err)
	}
	if _, err := a.s.DecideApproval(a.ctx, a.keys, denied.Approval.ID, a.user, false); err != nil {
		t.Fatal(err)
	}
	a.wantStatus(denied.Approval.ID, "DENIED")
	if q := a.queued(engine.TopicApproval); len(q) != 2 || q[1] != `{"id":"`+denied.Approval.ID.String()+`","approved":false}` {
		t.Errorf("queued %v, want the denial without a permit", q)
	}
	a.report(denied, contracts.ApprovalConsumed)
	a.wantStatus(denied.Approval.ID, "DENIED")
}

func TestStoreKillSwitch(t *testing.T) {
	a := newApprovalTenant(t)
	set := func(target engine.Target, on bool) {
		t.Helper()
		if err := a.s.SetKillSwitch(a.ctx, engine.KillSwitch{Target: target, On: on}, contracts.UserID{}, "test"); err != nil {
			t.Fatal(err)
		}
	}
	active := func(want ...string) {
		t.Helper()
		got := queryStrings(t, connectAs(t, testURL), "SELECT scope FROM revocations WHERE tenant_id = $1 AND lifted_at IS NULL AND reason = 'test' ORDER BY scope", a.id)
		if !slices.Equal(got, want) {
			t.Errorf("active = %v, want %v", got, want)
		}
	}
	token := engine.TargetToken(a.agent, contracts.NewTokenID())
	other := contracts.NewAgentID()
	if _, err := connectAs(t, testURL).Exec(t.Context(), `INSERT INTO agents (tenant_id, id, slug, name, caller_mode) VALUES ($1, $2, 'b', 'b', 'autonomous')`, a.id, other); err != nil {
		t.Fatal(err)
	}
	set(engine.TargetAgent(a.agent), false) // nothing to turn off
	set(engine.TargetAgent(a.agent), true)
	set(engine.TargetAgent(a.agent), true) // again
	set(engine.TargetTenant(), true)
	set(token, true)
	set(engine.TargetToken(a.agent, contracts.NewTokenID()), true)
	active("agent", "tenant", "token", "token")
	set(engine.TargetTenant(), false)
	active("agent", "token", "token")
	set(engine.TargetAgent(a.agent), false)
	active("token", "token")
	set(engine.TargetAgent(a.agent), true)
	set(engine.TargetAgent(other), true)
	active("agent", "agent", "token", "token")
	set(engine.TargetAgent(other), false)
	active("agent", "token", "token")
	if err := a.s.SetKillSwitch(a.ctx, engine.KillSwitch{Target: token}, contracts.UserID{}, ""); !errors.Is(err, ErrPermanent) {
		t.Errorf("restoring a token = %v, want ErrPermanent", err)
	}
	if err := a.s.SetKillSwitch(a.ctx, engine.KillSwitch{On: true}, contracts.UserID{}, ""); err == nil {
		t.Error("a kill-switch without a target was accepted")
	}
	var events []string
	for _, e := range a.queued(engine.TopicKillSwitch) {
		var k engine.KillSwitch
		if err := json.Unmarshal([]byte(e), &k); err != nil {
			t.Fatal(err)
		}
		state := "off"
		if k.On {
			state = "on"
		}
		events = append(events, k.Target.Scope+" "+state)
	}
	if got := strings.Join(events, ", "); got != "agent on, tenant on, token on, token on, tenant off, agent off, agent on, agent on, agent off" {
		t.Errorf("queued %s", got)
	}
}

// TestKillSwitchOrder flips one switch from many places. The event with the highest ID
// must say what Postgres says in the end.
func TestKillSwitchOrder(t *testing.T) {
	a := newApprovalTenant(t)
	for range 5 {
		var wg sync.WaitGroup
		for i := range 10 {
			wg.Go(func() {
				if err := a.s.SetKillSwitch(a.ctx, engine.KillSwitch{Target: engine.TargetTenant(), On: i%2 == 0}, contracts.UserID{}, ""); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		active := queryStrings(t, connectAs(t, testURL), "SELECT scope FROM revocations WHERE tenant_id = $1 AND lifted_at IS NULL", a.id)
		events := a.queued(engine.TopicKillSwitch)
		on := strings.Contains(events[len(events)-1], `"on":true`)
		if len(active) > 1 || on != (len(active) == 1) {
			t.Fatalf("active = %v, but the last event is %s", active, events[len(events)-1])
		}
		for i, e := range events { // on and off take turns
			if strings.Contains(e, `"on":true`) != (i%2 == 0) {
				t.Fatalf("event %d is %s", i, e)
			}
		}
	}
}

// decisions returns the audit events that a person caused, newest first.
func (a *approvalTenant) decisions() []contracts.AuditEvent {
	a.Helper()
	entries, err := a.s.AuditEntries(a.ctx, AuditFilter{Limit: 100})
	if err != nil {
		a.Fatal(err)
	}
	var out []contracts.AuditEvent
	for _, r := range entries {
		var e contracts.AuditEvent
		if err := json.Unmarshal(r.Payload, &e); err != nil {
			a.Fatal(err)
		}
		if e.DecidedBy.IsZero() != (r.DecidedBy == "") {
			a.Errorf("row %d names %q for %s", r.Seq, r.DecidedBy, e.DecidedBy)
		}
		if !e.DecidedBy.IsZero() {
			out = append(out, e)
		}
	}
	return out
}

// intact verifies the chain, whose rows after the first few are signed with the real key.
func (a *approvalTenant) intact(decided int) {
	a.Helper()
	rows, err := a.s.AuditRows(a.ctx, 0, 1000)
	if err != nil {
		a.Fatal(err)
	}
	head, n := audit.Head{Tenant: a.id}, 0
	for _, r := range rows {
		key := testKey.Public().(ed25519.PublicKey)
		if bytes.Contains(r.Payload, []byte(`"decided_by"`)) {
			key, n = a.keys.Audit.Public().Key(), n+1
		}
		if head, err = audit.Verify(key, head, r); err != nil {
			a.Fatal(err)
		}
	}
	if n != decided {
		a.Errorf("%d decisions in the audit log, want %d", n, decided)
	}
	if last, count, err := a.s.AuditHead(a.ctx); err != nil || last != head || count != head.Seq {
		a.Errorf("AuditHead() = %+v, %d, %v, want %+v", last, count, err, head)
	}
}

// TestDecisionsAreOnRecord checks that the signed log names the person who decided.
func TestDecisionsAreOnRecord(t *testing.T) {
	for name, tt := range map[string]struct {
		approve  bool
		decision contracts.Effect
		deny     contracts.DenyStatus
		state    contracts.ApprovalState
	}{
		"approve": {true, contracts.EffectAllow, "", contracts.ApprovalApproved},
		"deny":    {false, contracts.EffectDeny, contracts.StatusApprovalDenied, contracts.ApprovalDenied},
	} {
		t.Run(name, func(t *testing.T) {
			a := newApprovalTenant(t)
			want := a.ask(time.Hour)
			want.Decision, want.RuleIDs = contracts.EffectRequireApproval, []string{"pay"}
			want.Reservation.Quotas = map[string]int64{"org:q": 60}
			a.save(want)
			a.report(want, contracts.ApprovalPending) // the agent asked again
			before := time.Now().Add(-time.Millisecond)
			got, err := a.s.DecideApproval(a.ctx, a.keys, want.Approval.ID, a.user, tt.approve)
			if err != nil {
				t.Fatal(err)
			}
			if got.ID == want.ID || got.ID.IsZero() || got.OccurredAt.Before(before) || got.OccurredAt.After(time.Now()) {
				t.Errorf("event %s at %s", got.ID, got.OccurredAt)
			}
			want.ID, want.OccurredAt, want.DecidedBy = got.ID, got.OccurredAt, a.user
			want.Decision, want.DenyStatus, want.Approval.State = tt.decision, tt.deny, tt.state
			if !reflect.DeepEqual(got, want) {
				t.Errorf("event = %+v\nwant    %+v", got, want)
			}
			if saved := a.decisions(); len(saved) != 1 || !reflect.DeepEqual(saved[0], want) {
				t.Errorf("saved %+v, want %+v", saved, want)
			}
			// What does not count leaves nothing behind.
			if _, err := a.s.DecideApproval(a.ctx, a.keys, want.Approval.ID, a.user, !tt.approve); !errors.Is(err, ErrNotPending) {
				t.Errorf("a second answer = %v, want ErrNotPending", err)
			}
			a.intact(1)
		})
	}

	for happened, state := range map[bool]contracts.ReservationState{true: contracts.StateCommitted, false: contracts.StateReleased} {
		for _, approved := range []bool{true, false} {
			a := newApprovalTenant(t)
			want := a.ask(time.Hour)
			want.Decision, want.DenyStatus = contracts.EffectRequireApproval, contracts.StatusPendingApproval
			if !approved {
				// In shadow mode, this is what would have stopped the call.
				want.Decision, want.DenyStatus, want.Mode, want.Approval = contracts.EffectAllow, contracts.StatusQuotaExceeded, contracts.ModeShadow, nil
			}
			a.save(want)
			sent := want
			r := *want.Reservation
			r.State, r.SentAt = contracts.StateInDoubt, new(now)
			sent.ID, sent.Reservation = contracts.NewAuditID(), &r
			if approved {
				sent.DenyStatus = ""
				sent.Approval = &contracts.Approval{ID: want.Approval.ID, State: contracts.ApprovalConsumed, ExpiresAt: want.Approval.ExpiresAt}
			}
			a.save(sent)
			got, err := a.s.ReconcileReservation(a.ctx, a.keys, r.ID, a.user, happened)
			if err != nil {
				t.Fatal(err)
			}
			want = sent
			want.ID, want.OccurredAt, want.DecidedBy, r.State = got.ID, got.OccurredAt, a.user, state
			if got.ID == sent.ID || !reflect.DeepEqual(got, want) || !reflect.DeepEqual(a.decisions(), []contracts.AuditEvent{want}) {
				t.Errorf("event = %+v\nwant    %+v", got, want)
			}
			a.intact(1)
		}
	}
}

// TestRepeatedEventChangesNothing is about an event that Redis hands out twice.
func TestRepeatedEventChangesNothing(t *testing.T) {
	a := newApprovalTenant(t)
	e := a.ask(time.Hour)
	changed := func() []string {
		t.Helper()
		return queryStrings(t, connectAs(t, testURL), "SELECT updated_at::text FROM quota_reservations WHERE tenant_id = $1", a.id)
	}
	a.save(e)
	before := changed()
	a.save(e)
	if after := changed(); len(before) != 1 || !slices.Equal(after, before) {
		t.Errorf("changed at %v, then at %v", before, after)
	}
	a.intact(0)
}

func TestRuntimeCannotForgeADecision(t *testing.T) {
	a := newApprovalTenant(t)
	e := a.ask(time.Hour)
	e.DecidedBy = a.user
	if err := a.s.AppendAudit(a.ctx, testKey, "kid-1", e); err == nil {
		t.Error("an event that names a person was accepted from a runtime")
	}
	a.wantStatus(e.Approval.ID)
	a.intact(0)
}

// TestDecideWhileEventsArrive would hang or fail if the two took their locks in another order.
func TestDecideWhileEventsArrive(t *testing.T) {
	a := newApprovalTenant(t)
	const n = 20
	asked := make([]contracts.AuditEvent, n)
	for i := range asked {
		asked[i] = a.ask(time.Hour)
		a.save(asked[i])
	}
	errs := make(chan error, 2*n)
	for _, e := range asked {
		go func() {
			_, err := a.s.DecideApproval(a.ctx, a.keys, e.Approval.ID, a.user, true)
			errs <- err
		}()
		again := e
		again.ID = contracts.NewAuditID()
		again.Approval = &contracts.Approval{ID: e.Approval.ID, State: contracts.ApprovalExpired, ExpiresAt: e.Approval.ExpiresAt}
		go func() { errs <- a.s.AppendAudit(a.ctx, testKey, "kid-1", again) }()
	}
	decided := n
	for range 2 * n {
		if err := <-errs; errors.Is(err, ErrNotPending) {
			decided--
		} else if err != nil {
			t.Error(err)
		}
	}
	a.intact(decided)
}

func TestTickets(t *testing.T) {
	a := newApprovalTenant(t)
	ids := func(pending bool) (out []contracts.ApprovalID) {
		t.Helper()
		tickets, err := a.s.Tickets(a.ctx, pending)
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range tickets {
			out = append(out, k.ID)
		}
		return out
	}
	later, sooner, late, denied := a.ask(2*time.Hour), a.ask(time.Hour), a.ask(-time.Second), a.ask(time.Hour)
	for _, e := range []contracts.AuditEvent{later, sooner, late, denied} {
		a.save(e)
	}
	if _, err := a.s.DecideApproval(a.ctx, a.keys, denied.Approval.ID, a.user, false); err != nil {
		t.Fatal(err)
	}
	if got, want := ids(true), []contracts.ApprovalID{sooner.Approval.ID, later.Approval.ID}; !slices.Equal(got, want) {
		t.Errorf("pending = %v, want %v", got, want)
	}
	if got, want := ids(false), []contracts.ApprovalID{denied.Approval.ID, late.Approval.ID}; !slices.Equal(got, want) {
		t.Errorf("closed = %v, want %v", got, want)
	}
	got, err := a.s.Ticket(a.ctx, late.Approval.ID)
	if err != nil || got.Status != contracts.ApprovalExpired || got.Agent != "a" || got.DecidedBy != "" || got.DecidedAt != nil ||
		!got.ExpiresAt.Equal(late.Approval.ExpiresAt) || got.Event.ID != late.ID || time.Since(got.RequestedAt) > time.Minute {
		t.Errorf("late = %+v, %v", got, err)
	}
	if got, err = a.s.Ticket(a.ctx, denied.Approval.ID); err != nil || got.Status != contracts.ApprovalDenied || got.DecidedBy != "a@example.com" || got.DecidedAt == nil {
		t.Errorf("denied = %+v, %v", got, err)
	}
	_, other := newTenant(t, a.s)
	if _, err := a.s.Ticket(other, denied.Approval.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("another tenant's ticket = %v, want ErrNotFound", err)
	}
	for _, pending := range []bool{true, false} {
		if got, err := a.s.Tickets(other, pending); err != nil || len(got) != 0 {
			t.Errorf("another tenant sees %v, %v", got, err)
		}
	}
}
