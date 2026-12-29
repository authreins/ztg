package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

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

func TestDecideApproval(t *testing.T) {
	a := newApprovalTenant(t)
	e := a.ask(time.Hour)
	a.save(e)
	_, otherCtx := newTenant(t, a.s)
	if err := a.s.DecideApproval(otherCtx, a.keys.HITL, e.Approval.ID, a.user, true); !errors.Is(err, ErrNotPending) {
		t.Errorf("another tenant's answer = %v, want ErrNotPending", err)
	}
	if err := a.s.DecideApproval(a.ctx, a.keys.HITL, e.Approval.ID, contracts.NewUserID(), true); err == nil {
		t.Error("an unknown user's answer was accepted")
	}
	a.wantStatus(e.Approval.ID, "PENDING")

	errs := make([]error, 8)
	var wg sync.WaitGroup
	for i := range errs {
		wg.Go(func() { errs[i] = a.s.DecideApproval(a.ctx, a.keys.HITL, e.Approval.ID, a.user, true) })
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
	if err := a.s.DecideApproval(a.ctx, a.keys.HITL, late.Approval.ID, a.user, true); !errors.Is(err, ErrNotPending) {
		t.Errorf("an answer after the deadline = %v, want ErrNotPending", err)
	}
	if err := a.s.DecideApproval(a.ctx, a.keys.HITL, denied.Approval.ID, a.user, false); err != nil {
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
		if err := a.s.SetKillSwitch(a.ctx, engine.KillSwitch{Target: target, On: on}, "test"); err != nil {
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
	if err := a.s.SetKillSwitch(a.ctx, engine.KillSwitch{Target: token}, ""); !errors.Is(err, ErrPermanent) {
		t.Errorf("restoring a token = %v, want ErrPermanent", err)
	}
	if err := a.s.SetKillSwitch(a.ctx, engine.KillSwitch{On: true}, ""); err == nil {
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
				if err := a.s.SetKillSwitch(a.ctx, engine.KillSwitch{Target: engine.TargetTenant(), On: i%2 == 0}, ""); err != nil {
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

// TestSaveReleased covers calls that a kill-switch stopped while they waited for approval.
func TestSaveReleased(t *testing.T) {
	a := newApprovalTenant(t)
	pending, approved, sent, other := a.ask(time.Hour), a.ask(time.Hour), a.ask(time.Hour), a.ask(time.Hour)
	for _, e := range []contracts.AuditEvent{pending, approved, sent, other} {
		a.save(e)
	}
	for _, e := range []contracts.AuditEvent{approved, sent} {
		if err := a.s.DecideApproval(a.ctx, a.keys.HITL, e.Approval.ID, a.user, true); err != nil {
			t.Fatal(err)
		}
	}
	done := *sent.Reservation
	done.State, done.SentAt = contracts.StateCommitted, new(now)
	sent.Reservation = &done
	a.report(sent, contracts.ApprovalConsumed)

	ids := []contracts.ReservationID{pending.Reservation.ID, approved.Reservation.ID, sent.Reservation.ID, contracts.NewReservationID()}
	_, stranger := newTenant(t, a.s)
	if err := a.s.SaveReleased(stranger, ids); err != nil {
		t.Fatal(err)
	}
	a.wantStatus(pending.Approval.ID, "PENDING")
	for range 2 {
		if err := a.s.SaveReleased(a.ctx, ids); err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range []struct {
		e              contracts.AuditEvent
		ticket, budget string
	}{{pending, "EXPIRED", "RELEASED"}, {approved, "EXPIRED", "RELEASED"}, {sent, "CONSUMED", "COMMITTED"}, {other, "PENDING", "RESERVED"}} {
		a.wantStatus(want.e.Approval.ID, want.ticket)
		got := queryStrings(t, connectAs(t, testURL), "SELECT state FROM quota_reservations WHERE tenant_id = $1 AND id = $2", a.id, want.e.Reservation.ID)
		if !slices.Equal(got, []string{want.budget}) {
			t.Errorf("reservation = %v, want %s", got, want.budget)
		}
	}
}
