package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/authreins/ztg/internal/engine"
	"github.com/authreins/ztg/internal/store/postgres"
	"github.com/authreins/ztg/internal/tenant"
	"github.com/authreins/ztg/pkg/contracts"
	"github.com/authreins/ztg/pkg/ext"
)

// testSink keeps what it gets, or fails.
type testSink struct {
	mu     sync.Mutex
	err    error
	events []contracts.AuditEvent
}

func (s *testSink) Export(ctx context.Context, events []contracts.AuditEvent) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, events...)
	return s.err
}

func (g *gateway) save(e contracts.AuditEvent) {
	g.Helper()
	if err := g.app.store.AppendAudit(g.ctx, g.app.keys.Audit.Private(), g.app.keys.Audit.ID, e); err != nil {
		g.Fatal(err)
	}
}

// asked is a call that waits for approval.
func (g *gateway) asked(ttl time.Duration) contracts.AuditEvent {
	g.Helper()
	e := g.event()
	e.Connector, e.Tool, e.HumanSub, e.RuleIDs, e.PolicyVersion = "shop", "pay", "ann", []string{"p/pay"}, 7
	e.RedactedArgs, e.Decision, e.DenyStatus = json.RawMessage(`{"to":"alice"}`), contracts.EffectRequireApproval, contracts.StatusPendingApproval
	e.Reservation = &contracts.Reservation{
		ID: contracts.NewReservationID(), AuditID: e.ID, Write: true, State: contracts.StateReserved, Amount: new(contracts.Cents(5000)), Currency: "USD",
	}
	e.Approval = &contracts.Approval{ID: contracts.NewApprovalID(), State: contracts.ApprovalPending, ExpiresAt: time.Now().Add(ttl).UTC().Truncate(time.Millisecond)}
	g.save(e)
	return e
}

// inDoubt is a call that was sent, but got no clear answer.
func (g *gateway) inDoubt() contracts.AuditEvent {
	g.Helper()
	e := g.asked(time.Hour)
	r := *e.Reservation
	r.State, r.SentAt = contracts.StateInDoubt, new(time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC))
	e.ID, e.Reservation, e.DenyStatus = contracts.NewAuditID(), &r, ""
	e.Approval = &contracts.Approval{ID: e.Approval.ID, State: contracts.ApprovalConsumed, ExpiresAt: e.Approval.ExpiresAt}
	g.save(e)
	return e
}

func stamp(t time.Time) string { return t.Format(time.RFC3339Nano) }

func TestApprovalsAPI(t *testing.T) {
	exported := &testSink{}
	c := newConsole(idleGateway(t), func(_ *Config, h *ext.ControlHooks) { h.AuditSink = exported })
	c.want("no approvals", c.ok("GET", "approvals?view=pending", nil), body{"approvals": []any{}})
	yes, no, late := c.asked(time.Hour), c.asked(2*time.Hour), c.asked(-time.Second)

	id := yes.Approval.ID.String()
	got := c.ok("GET", "approvals/"+id, nil)
	if at, err := time.Parse(time.RFC3339, fmt.Sprint(got["requested_at"])); err != nil || time.Since(at).Abs() > time.Minute {
		t.Errorf("requested_at = %v, %v", got["requested_at"], err)
	}
	delete(got, "requested_at")
	c.want("a pending approval", got, body{
		"id": id, "status": "PENDING", "agent": "a", "connector": "shop", "tool": "pay", "redacted_args": body{"to": "alice"}, "write": true,
		"amount_cents": 5000.0, "currency": "USD", "human": "ann", "trigger": "cron", "rule_ids": []any{"p/pay"}, "policy_version": 7.0,
		"expires_at": stamp(yes.Approval.ExpiresAt),
	})
	ids := func(view string) (out []any) {
		t.Helper()
		for _, a := range c.ok("GET", "approvals?view="+view, nil)["approvals"].([]any) {
			out = append(out, field(a, "id"))
		}
		return out
	}
	c.want("pending", ids("pending"), []any{id, no.Approval.ID.String()})
	c.want("closed", ids("closed"), []any{late.Approval.ID.String()})

	decide := "approvals/" + id + "/decide"
	c.refused("viewer", "POST", decide, body{"approve": true}, 403, "FORBIDDEN")
	c.refused("approver", "POST", decide, body{}, 422, "INVALID")
	c.refused("approver", "POST", decide, body{"approve": nil}, 422, "INVALID")
	c.refused("approver", "POST", decide, body{"approve": true, "user": "x"}, 400, "BAD_REQUEST")
	c.refused("approver", "POST", "approvals/"+late.Approval.ID.String()+"/decide", body{"approve": true}, 409, "NOT_PENDING")
	c.refused("approver", "POST", "approvals/x/decide", body{"approve": true}, 404, "NOT_FOUND")
	c.refused("viewer", "GET", "approvals/x", nil, 404, "NOT_FOUND")
	c.refused("viewer", "GET", "approvals", nil, 422, "INVALID")
	if len(exported.events) != 0 {
		t.Errorf("exported %+v before there was a decision", exported.events)
	}

	if status, out := c.call("approver", "POST", decide, body{"approve": true}); status != 204 {
		t.Fatalf("approve = %d %v", status, out)
	}
	c.refused("admin", "POST", decide, body{"approve": false}, 409, "NOT_PENDING")
	c.ok("POST", "approvals/"+no.Approval.ID.String()+"/decide", body{"approve": false})
	for id, want := range map[contracts.ApprovalID][2]any{
		yes.Approval.ID: {"APPROVED", "approver@example.com"}, no.Approval.ID: {"DENIED", "admin@example.com"}, late.Approval.ID: {"EXPIRED", nil},
	} {
		a := c.ok("GET", "approvals/"+id.String(), nil)
		c.want("a closed approval", [2]any{a["status"], a["decided_by"]}, want)
		if (a["decided_at"] != nil) != (want[1] != nil) {
			t.Errorf("decided_at = %v", a["decided_at"])
		}
	}
	c.want("nothing pending", ids("pending"), []any(nil))
	if e := exported.events; len(e) != 2 || e[0].DecidedBy != c.users["approver"].User || e[0].Decision != contracts.EffectAllow || e[1].Decision != contracts.EffectDeny {
		t.Errorf("exported %+v, want the two decisions", e)
	}

	// The browser may be gone by the time of the export.
	gone, cancel := context.WithCancel(c.ctx)
	cancel()
	if c.api.export(gone, no); len(exported.events) != 3 {
		t.Error("a decision was not exported")
	}

	// Another tenant sees and changes nothing.
	pending := c.asked(time.Hour)
	other, err := c.app.store.CreateTenant(t.Context(), "other", "Other")
	if err != nil {
		t.Fatal(err)
	}
	c.addUser("stranger", other, "admin")
	c.refused("stranger", "GET", "approvals/"+pending.Approval.ID.String(), nil, 404, "NOT_FOUND")
	c.refused("stranger", "POST", "approvals/"+pending.Approval.ID.String()+"/decide", body{"approve": true}, 409, "NOT_PENDING")
	c.want("status", c.ok("GET", "approvals/"+pending.Approval.ID.String(), nil)["status"], "PENDING")

	// A sink that is down does not undo or hide a decision.
	exported.err = errors.New("sink down")
	c.ok("POST", "approvals/"+pending.Approval.ID.String()+"/decide", body{"approve": true})
	if !strings.Contains(c.logs.String(), "sink down") {
		t.Error("the failed export is not in the log")
	}
}

func TestCallsInDoubtAPI(t *testing.T) {
	exported := &testSink{}
	c := newConsole(idleGateway(t), func(_ *Config, h *ext.ControlHooks) { h.AuditSink = exported })
	c.want("no calls", c.ok("GET", "calls-in-doubt", nil), body{"calls": []any{}})
	c.asked(time.Hour) // not in doubt
	e, second := c.inDoubt(), c.inDoubt()
	id := e.Reservation.ID.String()
	calls := c.ok("GET", "calls-in-doubt", nil)["calls"].([]any)
	if len(calls) != 2 {
		t.Fatalf("calls = %v, want 2", calls)
	}
	c.want("a call in doubt", calls[1], body{
		"id": id, "idempotency_key": engine.IdempotencyKey(e.Reservation.ID), "agent": "a", "connector": "shop", "tool": "pay",
		"redacted_args": body{"to": "alice"}, "write": true, "amount_cents": 5000.0, "currency": "USD", "human": "ann", "trigger": "cron",
		"rule_ids": []any{"p/pay"}, "policy_version": 7.0, "sent_at": "2026-12-28T10:00:00Z",
	})

	path := "calls-in-doubt/" + id + "/reconcile"
	other, err := c.app.store.CreateTenant(t.Context(), "other", "Other")
	if err != nil {
		t.Fatal(err)
	}
	c.addUser("stranger", other, "admin")
	c.want("another tenant's calls", len(field(only(c.call("stranger", "GET", "calls-in-doubt", nil)), "calls").([]any)), 0)
	c.refused("stranger", "POST", path, body{"happened": true}, 409, "NOT_IN_DOUBT")
	c.refused("viewer", "POST", path, body{"happened": true}, 403, "FORBIDDEN")
	c.refused("approver", "POST", path, body{}, 422, "INVALID")
	c.refused("approver", "POST", "calls-in-doubt/x/reconcile", body{"happened": true}, 404, "NOT_FOUND")
	if status, out := c.call("approver", "POST", path, body{"happened": true}); status != 204 {
		t.Fatalf("reconcile = %d %v", status, out)
	}
	c.refused("approver", "POST", path, body{"happened": false}, 409, "NOT_IN_DOUBT")
	c.ok("POST", "calls-in-doubt/"+second.Reservation.ID.String()+"/reconcile", body{"happened": false})
	c.want("no calls left", c.ok("GET", "calls-in-doubt", nil), body{"calls": []any{}})
	for r, want := range map[contracts.ReservationID]string{e.Reservation.ID: "COMMITTED", second.Reservation.ID: "RELEASED"} {
		c.want("state", c.query("SELECT state FROM quota_reservations WHERE id = $1", r), want)
	}
	if got := exported.events; len(got) != 2 || got[0].Reservation.State != contracts.StateCommitted || got[1].Reservation.State != contracts.StateReleased {
		t.Errorf("exported %+v, want the two answers", got)
	}
}

func only(_ int, b body) body { return b }

func TestAuditAPI(t *testing.T) {
	c := newConsole(idleGateway(t))
	c.want("no events", c.ok("GET", "audit", nil), body{"events": []any{}})
	if _, err := c.admin.Exec(t.Context(), `INSERT INTO agents (tenant_id, id, slug, name, caller_mode) VALUES ($1, $1, 'b', 'b', 'autonomous')`, c.id); err != nil {
		t.Fatal(err)
	}
	var second contracts.AgentID
	if err := second.UnmarshalText([]byte(c.id.String())); err != nil {
		t.Fatal(err)
	}
	asked := c.asked(time.Hour) // 1
	denied := c.event()         // 2
	denied.AgentID, denied.Decision, denied.DenyStatus = second, contracts.EffectDeny, contracts.StatusPolicyDenied
	c.save(denied)
	c.save(c.event())                                                                      // 3
	c.ok("POST", "approvals/"+asked.Approval.ID.String()+"/decide", body{"approve": true}) // 4

	seqs := func(query string) (out []any) {
		t.Helper()
		for _, e := range c.ok("GET", "audit?"+query, nil)["events"].([]any) {
			out = append(out, field(e, "seq"))
		}
		return out
	}
	for query, want := range map[string][]any{
		"": {4.0, 3.0, 2.0, 1.0}, "before=3": {2.0, 1.0}, "agent=a": {4.0, 3.0, 1.0}, "agent=b": {2.0}, "agent=c": nil,
		"decision=DENY": {2.0}, "decision=ALLOW": {4.0, 3.0}, "decision=REQUIRE_APPROVAL&agent=a": {1.0}, "limit=1&agent=a&before=4": {3.0}, "before=1": nil,
	} {
		c.want(query, seqs(query), want)
	}
	page := c.ok("GET", "audit?limit=2", nil)
	c.want("the next page", page["next_before"], 3.0)
	c.want("no next page", c.ok("GET", "audit?limit=5", nil)["next_before"], nil)
	e := page["events"].([]any)[0]
	c.want("the decision", [...]any{field(e, "agent"), field(e, "decided_by"), field(e, "event", "decision"), field(e, "event", "approval", "state"), field(e, "event", "decided_by"), field(e, "hash")},
		[...]any{"a", "admin@example.com", "ALLOW", "APPROVED", c.users["admin"].User.String(), c.query("SELECT encode(row_hash, 'hex') FROM audit_logs WHERE seq = 4")})
	for _, bad := range []string{"limit=0", "limit=201", "limit=x", "before=0", "before=-1", "before=x", "agent=%00", "decision=allow", "decision=%00"} {
		c.refused("viewer", "GET", "audit?"+bad, nil, 422, "INVALID")
	}
	other, err := c.app.store.CreateTenant(t.Context(), "other", "Other")
	if err != nil {
		t.Fatal(err)
	}
	c.addUser("stranger", other, "viewer")
	_, out := c.call("stranger", "GET", "audit", nil)
	c.want("another tenant's log", out, body{"events": []any{}})
}

// TestVerifyAudit changes the log as somebody with full access to Postgres could.
func TestVerifyAudit(t *testing.T) {
	c := newConsole(idleGateway(t))
	verify := func() (body, error) {
		t.Helper()
		answer := c.ok("GET", "audit/verify", nil)
		rows, hash, err := VerifyAudit(t.Context(), c.cfg) // what ztg-ctl does
		c.want("ztg-ctl", [...]any{err == nil, float64(rows), hash}, [...]any{answer["ok"], answer["verified"], answer["hash"]})
		if err != nil {
			c.want("the problem", answer["problem"], err.Error())
		}
		return answer, err
	}
	c.want("an empty log", first(verify()), body{"ok": true, "verified": 0.0, "hash": strings.Repeat("0", 64)})
	for range verifyBatch + 2 {
		c.save(c.event())
	}
	last := float64(verifyBatch + 2)
	hash := func(seq int) string {
		return c.query("SELECT encode(row_hash, 'hex') FROM audit_logs WHERE seq = $1", seq)
	}
	c.want("an intact log", first(verify()), body{"ok": true, "verified": last, "hash": hash(verifyBatch + 2)})

	for name, tt := range map[string]struct {
		change, problem string
		verified        float64
	}{
		"a changed row":        {`UPDATE audit_logs SET payload = convert_to(replace(convert_from(payload, 'UTF8'), 'ALLOW', 'DENY'), 'UTF8') WHERE seq = 5`, "at row 5: contents", 4},
		"a missing row":        {`DELETE FROM audit_logs WHERE seq = 7`, "expected row 7", 6},
		"missing last rows":    {`DELETE FROM audit_logs WHERE seq > 1000`, "the rows after 1000 are missing", 1000},
		"an empty log":         {`DELETE FROM audit_logs`, "the rows after 0 are missing", 0},
		"a copy between":       {`INSERT INTO audit_logs SELECT tenant_id, gen_random_uuid(), occurred_at, seq, prev_hash, row_hash, payload, row_sig, kid FROM audit_logs WHERE seq = 1000`, "1003 rows instead of 1002", last},
		"a row after":          {`INSERT INTO audit_logs SELECT tenant_id, gen_random_uuid(), occurred_at, 1003, prev_hash, row_hash, payload, row_sig, kid FROM audit_logs WHERE seq = 1`, "1003 rows instead of 1002", last},
		"another head":         {`UPDATE audit_heads SET row_hash = sha256('x')`, "row 1002 is not the one", last},
		"a head from the past": {`UPDATE audit_heads SET seq = 900, row_hash = (SELECT row_hash FROM audit_logs WHERE seq = 900)`, "1002 rows instead of 900", 900},
	} {
		tx, err := c.admin.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		// Keep a copy, because the changes must be committed for others to see them.
		for _, sql := range []string{"CREATE TABLE copy_logs AS TABLE audit_logs", "CREATE TABLE copy_heads AS TABLE audit_heads", tt.change} {
			if _, err := tx.Exec(t.Context(), sql); err != nil {
				t.Fatal(name, err)
			}
		}
		if err := tx.Commit(t.Context()); err != nil {
			t.Fatal(err)
		}
		got, err := verify()
		if err == nil || got["ok"] != false || got["verified"] != tt.verified || !strings.Contains(fmt.Sprint(got["problem"]), tt.problem) {
			t.Errorf("%s: %v, %v, want %q after %v rows", name, got, err, tt.problem, tt.verified)
		}
		for _, sql := range []string{
			"DELETE FROM audit_logs", "INSERT INTO audit_logs TABLE copy_logs", "UPDATE audit_heads h SET seq = c.seq, row_hash = c.row_hash FROM copy_heads c WHERE c.tenant_id = h.tenant_id",
			"DROP TABLE copy_logs, copy_heads",
		} {
			if _, err := c.admin.Exec(t.Context(), sql); err != nil {
				t.Fatal(name, err)
			}
		}
	}
	c.want("the log as it was", first(verify())["ok"], true)
	if !strings.Contains(c.logs.String(), "the audit log was changed") {
		t.Error("a changed log leaves no trace in the program's log")
	}

	c.api.verifying.Lock()
	c.refused("viewer", "GET", "audit/verify", nil, 429, "BUSY")
	c.api.verifying.Unlock()
	c.ok("GET", "audit/verify", nil)
	cfg := c.cfg
	cfg.MasterKey = slices.Repeat([]byte{9}, 32)
	if rows, _, err := VerifyAudit(t.Context(), cfg); err == nil || rows != 0 {
		t.Errorf("another key = %d, %v, want an error at the first row", rows, err)
	}
}

func first(b body, _ error) body { return b }

// TestVerifyWhileEventsArrive makes sure that new rows do not look like a changed log.
func TestVerifyWhileEventsArrive(t *testing.T) {
	c := newConsole(idleGateway(t))
	done := make(chan error, 1)
	events := make([]contracts.AuditEvent, 200)
	for i := range events {
		events[i] = c.event()
	}
	go func() {
		for _, e := range events {
			if err := c.app.store.AppendAudit(c.ctx, c.app.keys.Audit.Private(), c.app.keys.Audit.ID, e); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	for running := true; running; {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
			running = false
		default:
		}
		if got := c.ok("GET", "audit/verify", nil); got["ok"] != true {
			t.Fatal(got)
		}
	}
}

// TestApproveThroughTheAPI follows two calls from a runtime to the console and back.
func TestApproveThroughTheAPI(t *testing.T) {
	c := newConsole(newGateway(t, newConfig(t), ext.Defaults().Control))
	c.ready()
	e := c.runtime()
	for i, approve := range []bool{true, false} {
		result := make(chan engine.Result, 1)
		sent := false
		go func() {
			result <- e.Do(t.Context(), c.pay(fmt.Sprint("person ", i)), func(context.Context, engine.Dispatch) engine.Outcome {
				sent = true
				return engine.OutcomeDone
			})
		}()
		var waiting any
		c.eventually("the approval is in the console", func() bool {
			waiting = field(c.ok("GET", "approvals?view=pending", nil), "approvals", 0)
			return waiting != nil
		})
		c.want("arguments", field(waiting, "redacted_args"), body{"to": fmt.Sprint("person ", i)})
		if status, out := c.call("approver", "POST", fmt.Sprintf("approvals/%v/decide", field(waiting, "id")), body{"approve": approve}); status != 204 {
			t.Fatalf("decide = %d %v", status, out)
		}
		r := <-result
		if sent != approve || (r.Deny == nil) != approve {
			t.Errorf("approve = %t: sent = %t, %+v", approve, sent, r.Deny)
		}
		if !approve && r.Deny.Status != contracts.StatusApprovalDenied {
			t.Errorf("status = %s", r.Deny.Status)
		}
		want := map[bool]string{true: "CONSUMED", false: "DENIED"}[approve]
		c.eventually("the approval is "+want, func() bool {
			return c.ok("GET", fmt.Sprintf("approvals/%v", field(waiting, "id")), nil)["status"] == want
		})
	}
	c.eventually("the audit queue is empty", func() bool { return testRedis(t).XLen(t.Context(), "ztg:audit:stream").Val() == 0 })
	var decided []any
	for _, e := range c.ok("GET", "audit", nil)["events"].([]any) {
		if by := field(e, "decided_by"); by != nil {
			decided = append(decided, by, field(e, "event", "decision"), field(e, "event", "approval", "state"))
		}
	}
	c.want("the decisions in the log", decided, []any{"approver@example.com", "DENY", "DENIED", "approver@example.com", "ALLOW", "APPROVED"})
	c.want("the log", c.ok("GET", "audit/verify", nil)["ok"], true)
}

// TestRuntimeCannotDecide sends what a runtime with a stolen Redis login could.
func TestRuntimeCannotDecide(t *testing.T) {
	c := newConsole(idleGateway(t))
	e := c.asked(time.Hour)
	forged := e
	forged.ID, forged.DecidedBy = contracts.NewAuditID(), c.user
	forged.Approval = &contracts.Approval{ID: e.Approval.ID, State: contracts.ApprovalApproved, ExpiresAt: e.Approval.ExpiresAt}
	good := c.event()
	c.append(forged, good)
	if _, err := c.app.saveAudit(tenant.NewContext(t.Context(), c.id)); err == nil {
		t.Error("the forged decision was saved")
	}
	c.want("status", c.ok("GET", "approvals/"+e.Approval.ID.String(), nil)["status"], "PENDING")
	entries, err := c.app.store.AuditEntries(c.ctx, postgres.AuditFilter{Limit: 10})
	if err != nil || len(entries) != 2 || !strings.Contains(string(entries[0].Payload), good.ID.String()) {
		t.Errorf("entries = %v, %v, want the honest event to pass", entries, err)
	}
}
