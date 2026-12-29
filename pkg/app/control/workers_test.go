package control

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	goredis "github.com/redis/go-redis/v9"

	"github.com/authreins/ztg/internal/audit"
	"github.com/authreins/ztg/internal/auth"
	"github.com/authreins/ztg/internal/engine"
	"github.com/authreins/ztg/internal/policy"
	"github.com/authreins/ztg/internal/store/postgres"
	"github.com/authreins/ztg/internal/store/postgres/sqlcgen"
	"github.com/authreins/ztg/internal/tenant"
	"github.com/authreins/ztg/pkg/contracts"
	"github.com/authreins/ztg/pkg/ext"
)

const payPack = `version: 1
name: p
connector: shop
rules:
  - {id: pay, category: hitl_escalation, effect: REQUIRE_APPROVAL, tools: [pay]}
  - {id: grant, category: access_surface, effect: ALLOW, tools: [pay, buy]}
quotas:
  - {id: rate, tools: [buy], window: 24h, max_calls: 3}
`

// gateway is a running ztg-control with one tenant, agent and approver.
type gateway struct {
	*testing.T
	cfg   Config
	app   *App
	ctx   context.Context // carries the tenant
	id    contracts.TenantID
	agent contracts.AgentID
	token contracts.TokenID
	user  contracts.UserID
	admin *pgx.Conn
	logs  *lockedBuffer
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func newGateway(t *testing.T, cfg Config, hooks ext.ControlHooks) *gateway {
	t.Helper()
	g := &gateway{T: t, cfg: cfg, logs: &lockedBuffer{}}
	g.app = g.replica(hooks)
	g.fill()
	return g
}

// idleGateway does not run, so a test can call the workers itself.
func idleGateway(t *testing.T) *gateway {
	t.Helper()
	g := &gateway{T: t, cfg: newConfig(t), logs: &lockedBuffer{}}
	var err error
	if g.app, err = NewControlApp(t.Context(), g.cfg, ext.Defaults().Control, slog.New(slog.NewTextHandler(g.logs, nil))); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.app.Close)
	g.fill()
	return g
}

// fill adds an agent and a user to the default tenant.
func (g *gateway) fill() {
	g.Helper()
	g.agent, g.token, g.user = contracts.NewAgentID(), contracts.NewTokenID(), contracts.NewUserID()
	found, err := g.app.store.LookupTenant(g.Context(), defaultSlug)
	if err != nil {
		g.Fatal(err)
	}
	g.id, g.ctx = found.ID, tenant.NewContext(g.Context(), found.ID)
	if g.admin, err = pgx.Connect(g.Context(), g.cfg.AdminDatabaseURL); err != nil {
		g.Fatal(err)
	}
	g.Cleanup(func() { _ = g.admin.Close(context.Background()) })
	for _, sql := range []string{
		`INSERT INTO agents (tenant_id, id, slug, name, caller_mode) VALUES ($1, $2, 'a', 'a', 'autonomous')`,
		`INSERT INTO users (tenant_id, id, email, role) VALUES ($1, $2, 'a@example.com', 'approver')`,
	} {
		id := any(g.agent)
		if strings.Contains(sql, "users") {
			id = g.user
		}
		if _, err := g.admin.Exec(g.Context(), sql, g.id, id); err != nil {
			g.Fatal(err)
		}
	}
}

// ready publishes a policy and waits until the tenant can be used.
func (g *gateway) ready() {
	g.Helper()
	g.publish(time.Hour)
	g.eventually("Redis is ready (it is needed: `make dev-up`)", func() bool {
		ok, err := g.app.bus.Ready(g.Context(), g.id)
		return err == nil && ok
	})
}

// replica runs until the test ends.
func (g *gateway) replica(hooks ext.ControlHooks) *App {
	g.Helper()
	app, err := NewControlApp(g.Context(), g.cfg, hooks, slog.New(slog.NewTextHandler(g.logs, nil)))
	if err != nil {
		g.Fatal(err)
	}
	ctx, cancel := context.WithCancel(g.Context())
	done := make(chan error, 1)
	go func() { done <- app.Run(ctx) }()
	g.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			g.Errorf("Run = %v", err)
		}
	})
	return app
}

func (g *gateway) eventually(what string, ok func() bool) {
	g.Helper()
	for end := time.Now().Add(15 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			g.Fatalf("waited too long until %s; log:\n%s", what, g.logs)
		}
	}
}

func (g *gateway) query(sql string, args ...any) string {
	g.Helper()
	var s string
	if err := g.admin.QueryRow(g.Context(), sql, args...).Scan(&s); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		g.Fatal(err)
	}
	return s
}

func (g *gateway) publish(lease time.Duration) {
	g.Helper()
	doc, err := policy.ParsePack([]byte(payPack))
	if err != nil {
		g.Fatal(err)
	}
	keys, err := auth.DeriveKeys(g.cfg.MasterKey)
	if err != nil {
		g.Fatal(err)
	}
	if _, err := g.app.store.PublishPolicy(g.ctx, postgres.Publication{}, func(_ *sqlcgen.Queries, version int64) (contracts.SignedBundle, string, error) {
		shop := contracts.Connector{
			Slug: "shop", Kind: contracts.ConnectorOpenAPI, BaseURL: "https://shop.example", Secret: contracts.SecretRef{Provider: contracts.SecretSandbox},
			Tools: []contracts.ApprovedTool{{Name: "buy", SHA256: "1"}, {Name: "pay", SHA256: "2"}},
		}
		b, err := policy.Build(policy.Source{TenantID: g.id, TenantSlug: defaultSlug, Version: version, IssuedAt: time.Now(), Lease: lease, Connectors: []contracts.Connector{shop}, Agents: []policy.AgentSource{
			{ID: g.agent, Slug: "a", CallerMode: contracts.CallerAutonomous, Packs: []*policy.Document{doc}},
		}})
		if err != nil {
			return contracts.SignedBundle{}, "", err
		}
		s, err := policy.Sign(keys.Policy.Private(), b)
		return s, keys.Policy.ID, err
	}); err != nil {
		g.Fatal(err)
	}
}

// runtime is an engine that gets its policy the way a real one does.
func (g *gateway) runtime() *engine.Engine {
	g.Helper()
	keys, err := auth.DeriveKeys(g.cfg.MasterKey)
	if err != nil {
		g.Fatal(err)
	}
	holder := policy.NewHolder(g.id, keys.Policy.Public().Key())
	g.eventually("the policy is in Redis", func() bool {
		s, err := g.app.bus.LatestBundle(g.Context(), g.id)
		return err == nil && holder.Accept(s) == nil
	})
	switches := engine.NewRevocations()
	switches.Load(g.id, nil)
	return &engine.Engine{
		Bus: g.app.bus, Policy: func(contracts.TenantID) (*policy.Compiled, error) { return holder.Current(time.Now()) },
		Revocations: switches, PermitKey: keys.HITL.Public(), Log: slog.New(slog.DiscardHandler), Now: time.Now,
		Hold: 20 * time.Second, ApprovalTTL: engine.DefaultApprovalTTL, CallTimeout: time.Minute, MaxHeld: engine.DefaultMaxHeld,
	}
}

func (g *gateway) pay(args string) engine.Call {
	return engine.Call{
		Agent:     auth.Delegation{ID: g.token, Tenant: g.id, Agent: g.agent, Trigger: contracts.TriggerInteractive},
		Connector: "shop", Tool: "pay", Args: map[string]any{"to": args}, Definition: unchanged("pay"),
	}
}

// unchanged is an upstream that still offers what was approved.
func unchanged(tool string) func(context.Context, *policy.Connector) (string, error) {
	return func(_ context.Context, c *policy.Connector) (string, error) { return c.ApprovedSHA256(tool), nil }
}

func (g *gateway) event() contracts.AuditEvent {
	return contracts.AuditEvent{
		ID: contracts.NewAuditID(), TenantID: g.id, AgentID: g.agent, Trigger: contracts.TriggerCron, Tool: "list",
		ArgsSHA256: strings.Repeat("0", 64), Decision: contracts.EffectAllow, Mode: contracts.ModeEnforce, OccurredAt: time.Now().UTC().Truncate(time.Millisecond),
	}
}

func (g *gateway) append(events ...contracts.AuditEvent) {
	g.Helper()
	for _, e := range events {
		if err := g.app.bus.AppendAudit(g.Context(), e); err != nil {
			g.Fatal(err)
		}
	}
}

// chain verifies the tenant's audit log and returns its length.
func (g *gateway) chain() int {
	g.Helper()
	keys, err := auth.DeriveKeys(g.cfg.MasterKey)
	if err != nil {
		g.Fatal(err)
	}
	rows, err := g.app.store.AuditRows(g.ctx, 0, 10_000)
	if err != nil {
		g.Fatal(err)
	}
	head := audit.Head{Tenant: g.id}
	for _, r := range rows {
		if head, err = audit.Verify(keys.Audit.Public().Key(), head, r); err != nil {
			g.Fatal(err)
		}
	}
	return len(rows)
}

// TestApprovalFromEndToEnd follows a policy and an answer from Postgres to a runtime, and
// the audit events back.
func TestApprovalFromEndToEnd(t *testing.T) {
	g := newGateway(t, newConfig(t), ext.Defaults().Control)
	g.ready()
	e := g.runtime()
	ticket := func(status string) (id contracts.ApprovalID) {
		t.Helper()
		g.eventually("a ticket is "+status, func() bool {
			s := g.query("SELECT id::text FROM hitl_tickets WHERE tenant_id = $1 AND status = $2", g.id, status)
			return s != "" && id.UnmarshalText([]byte(s)) == nil
		})
		return id
	}
	state := func(id contracts.ApprovalID) string {
		return g.query(`SELECT r.state FROM quota_reservations r JOIN hitl_tickets t ON t.tenant_id = r.tenant_id AND t.reservation_id = r.id WHERE t.id = $1`, id)
	}

	result := make(chan engine.Result, 1)
	call := func(to string) {
		result <- e.Do(t.Context(), g.pay(to), func(context.Context, engine.Dispatch) engine.Outcome { return engine.OutcomeDone })
	}
	go call("alice")
	id := ticket("PENDING")
	if _, err := g.app.store.DecideApproval(g.ctx, g.app.keys, id, g.user, true); err != nil {
		t.Fatal(err)
	}
	if r := <-result; r.Deny != nil || r.Outcome != engine.OutcomeDone {
		t.Fatalf("the approved call = %+v, %+v", r, r.Deny)
	}
	g.eventually("the call is on record", func() bool { return state(id) == "COMMITTED" })
	if got := ticket("CONSUMED"); got != id {
		t.Errorf("consumed ticket %s, want %s", got, id)
	}

	// A kill-switch ends a call that waits, and the console learns that the ticket is over.
	go call("bob")
	id = ticket("PENDING")
	if err := g.app.store.SetKillSwitch(g.ctx, engine.KillSwitch{Target: engine.TargetAgent(g.agent), On: true}, contracts.UserID{}, "test"); err != nil {
		t.Fatal(err)
	}
	if r := <-result; r.Deny == nil {
		t.Fatalf("the call went out in spite of the kill-switch: %+v", r)
	}
	if got := ticket("EXPIRED"); got != id {
		t.Errorf("expired ticket %s, want %s", got, id)
	}
	g.eventually("the budget is given back", func() bool { return state(id) == "RELEASED" })
	g.eventually("the audit queue is empty", func() bool { return testRedis(t).XLen(t.Context(), "ztg:audit:stream").Val() == 0 })
	if n := g.chain(); n < 5 {
		t.Errorf("the audit log has %d rows", n)
	}
	// The relay marks an event only after Redis has it, so the call can be faster.
	g.eventually("no outbox events are left", func() bool {
		return g.query("SELECT count(*)::text FROM outbox_events WHERE published_at IS NULL") == "0"
	})
}

// TestKillSwitchReleasesAbandonedCall is about a call whose runtime is gone, so that only
// ztg-control can record what the kill-switch did.
func TestKillSwitchReleasesAbandonedCall(t *testing.T) {
	g := newGateway(t, newConfig(t), ext.Defaults().Control)
	g.ready()
	ev := g.event()
	req := engine.ReserveRequest{
		ID: contracts.NewReservationID(), AuditID: ev.ID, Tenant: g.id, Agent: g.agent, Token: g.token, Connector: "shop", Tool: "pay",
		ArgsSHA256: ev.ArgsSHA256, Write: true, Hold: time.Hour, Approval: contracts.NewApprovalID(),
	}
	got, err := g.app.bus.Reserve(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	ev.Connector, ev.Tool, ev.Approval = req.Connector, req.Tool, got.Approval
	ev.Reservation = &contracts.Reservation{ID: got.ID, AuditID: ev.ID, Write: true, State: contracts.StateReserved}
	g.append(ev)
	status := func() string { return g.query("SELECT status FROM hitl_tickets WHERE id = $1", req.Approval) }
	g.eventually("the ticket is saved", func() bool { return status() == "PENDING" })
	if err := g.app.store.SetKillSwitch(g.ctx, engine.KillSwitch{Target: engine.TargetTenant(), On: true}, contracts.UserID{}, ""); err != nil {
		t.Fatal(err)
	}
	g.eventually("the ticket is closed", func() bool { return status() == "EXPIRED" })
	if s := g.query("SELECT state FROM quota_reservations WHERE id = $1", req.ID); s != "RELEASED" {
		t.Errorf("reservation = %s, want RELEASED", s)
	}
}

type sink struct {
	mu   sync.Mutex
	got  []contracts.AuditID
	fail error
}

func (s *sink) Export(_ context.Context, events []contracts.AuditEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range events {
		s.got = append(s.got, e.ID)
	}
	return s.fail
}

func (s *sink) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.got)
}

// TestReplicasShareTheAuditLog runs three replicas on one queue.
func TestReplicasShareTheAuditLog(t *testing.T) {
	out := &sink{}
	hooks := ext.Defaults().Control
	hooks.AuditSink = out
	g := newGateway(t, newConfig(t), hooks)
	g.replica(hooks)
	g.replica(hooks)
	const n = 300
	want := make([]contracts.AuditID, n)
	for i := range want {
		e := g.event()
		want[i] = e.ID
		g.append(e)
	}
	stray := g.event()
	stray.TenantID = contracts.NewTenantID() // unknown, so it can never be saved
	g.append(stray)
	g.eventually("all events are exported", func() bool { return out.count() >= n })
	if got := g.chain(); got != n {
		t.Errorf("the audit log has %d rows, want %d", got, n)
	}
	sortIDs := func(a, b contracts.AuditID) int { return strings.Compare(a.String(), b.String()) }
	slices.SortFunc(out.got, sortIDs)
	slices.SortFunc(want, sortIDs)
	if !slices.Equal(out.got, want) {
		t.Errorf("the sink got %d events, want each of the %d saved ones once", len(out.got), n)
	}
	if left := testRedis(t).XLen(t.Context(), "ztg:audit:stream").Val(); left != 1 {
		t.Errorf("%d events are left in the queue, want only the one that cannot be saved", left)
	}
	g.eventually("the failure is logged", func() bool { return strings.Contains(g.logs.String(), "worker=audit") })
}

// TestAuditWithoutSink covers an export that fails, and hooks that leave the sink out.
func TestAuditWithoutSink(t *testing.T) {
	broken := &sink{fail: errors.New("SIEM is down")}
	for name, s := range map[string]ext.AuditSink{"broken": broken, "none": nil} {
		t.Run(name, func(t *testing.T) {
			hooks := ext.Defaults().Control
			hooks.AuditSink = s
			g := newGateway(t, newConfig(t), hooks)
			g.append(g.event(), g.event())
			g.eventually("both events are saved", func() bool { return g.chain() == 2 })
			if s != nil {
				g.eventually("the failure is logged", func() bool { return strings.Contains(g.logs.String(), "SIEM is down") })
			}
		})
	}
}

// TestBrokenSinkIsNotWaitedFor makes sure that only a failure to save slows the audit log down.
func TestBrokenSinkIsNotWaitedFor(t *testing.T) {
	hooks := ext.Defaults().Control
	hooks.AuditSink = &sink{fail: errors.New("SIEM is down")}
	app, _ := start(t, newConfig(t), hooks)
	found, err := app.store.LookupTenant(t.Context(), defaultSlug)
	if err != nil {
		t.Fatal(err)
	}
	g := &gateway{T: t, app: app, id: found.ID, agent: contracts.NewAgentID()}
	g.append(g.event())
	if again, err := app.saveAudit(t.Context()); !again || err == nil {
		t.Errorf("with a broken sink = %t, %v, want to go on and an error", again, err)
	}
	g.id = contracts.NewTenantID()
	g.append(g.event())
	if again, err := app.saveAudit(t.Context()); again || err == nil {
		t.Errorf("with an unknown tenant = %t, %v, want a pause and an error", again, err)
	}
}

func TestOutageDoesNotFillTheLog(t *testing.T) {
	var logs bytes.Buffer
	app := &App{log: slog.New(slog.NewTextHandler(&logs, nil))}
	ctx, cancel := context.WithCancel(t.Context())
	rounds := 0
	app.work(ctx, "relay", time.Millisecond, func(context.Context) (bool, error) {
		if rounds++; rounds == 20 {
			cancel()
		}
		return false, errors.New("down")
	})
	if n := strings.Count(logs.String(), "worker=relay"); rounds != 20 || n != 1 {
		t.Errorf("%d rounds logged %d errors, want 20 and 1", rounds, n)
	}
}

type slowSink struct{ begun, release chan struct{} }

func (s slowSink) Export(context.Context, []contracts.AuditEvent) error {
	close(s.begun)
	<-s.release
	return nil
}

// TestShutdownFinishesTheWork stops ztg-control in the middle of a round.
func TestShutdownFinishesTheWork(t *testing.T) {
	out := slowSink{make(chan struct{}), make(chan struct{})}
	hooks := ext.Defaults().Control
	hooks.AuditSink = out
	app, _ := start(t, newConfig(t), hooks)
	found, err := app.store.LookupTenant(t.Context(), defaultSlug)
	if err != nil {
		t.Fatal(err)
	}
	g := &gateway{T: t, app: app, id: found.ID, agent: contracts.NewAgentID()}
	g.append(g.event())
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- app.Run(ctx) }()
	<-out.begun
	cancel()
	select {
	case err := <-done:
		t.Errorf("Run = %v before the work was finished", err)
	case <-time.After(300 * time.Millisecond):
	}
	close(out.release)
	if !t.Failed() {
		if err := <-done; err != nil {
			t.Errorf("Run = %v", err)
		}
	}
}

// TestBrokenServerStopsTheWork makes sure that ztg-control exits, so that it is restarted.
func TestBrokenServerStopsTheWork(t *testing.T) {
	app, _ := start(t, newConfig(t), ext.Defaults().Control)
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = l.Close()
	done := make(chan error, 1)
	go func() { done <- app.serve(t.Context(), l) }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("serve on a closed listener succeeded")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the workers keep ztg-control from exiting")
	}
}

// TestRedisOutage starts ztg-control while Redis is down. The console must work, and
// nothing may get lost.
func TestRedisOutage(t *testing.T) {
	cfg := newConfig(t)
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close() // nothing listens there for now
	cfg.RedisURL = "redis://" + addr + "/" + testRedisDB
	g := newGateway(t, cfg, ext.Defaults().Control)
	if w := send(t, g.app, "GET", "setup", nil, nil); w.Code != 200 {
		t.Errorf("setup = %d %s", w.Code, w.Body)
	}
	if err := g.app.store.SetKillSwitch(g.ctx, engine.KillSwitch{Target: engine.TargetTenant(), On: true}, contracts.UserID{}, ""); err != nil {
		t.Fatal(err)
	}
	g.eventually("the outage is logged", func() bool {
		logs := g.logs.String()
		return strings.Contains(logs, "worker=relay") && strings.Contains(logs, "worker=audit") && strings.Contains(logs, "worker=maintain")
	})
	if n := g.query("SELECT count(*)::text FROM outbox_events WHERE published_at IS NULL"); n != "1" {
		t.Errorf("%s events wait in the outbox, want 1", n)
	}

	forward(t, addr, testRedis(t).Options().Addr)
	g.eventually("the kill-switch arrives", func() bool {
		switches, err := g.app.bus.KillSwitches(t.Context(), g.id)
		return err == nil && switches["tenant"].On
	})
	g.append(g.event())
	g.eventually("the event is saved", func() bool { return g.chain() == 1 })
}

// forward makes addr reach target until the test ends.
func forward(t *testing.T, addr, target string) {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			in, err := l.Accept()
			if err != nil {
				return
			}
			out, err := (&net.Dialer{}).DialContext(context.Background(), "tcp", target)
			if err != nil {
				_ = in.Close()
				continue
			}
			for _, pair := range [][2]net.Conn{{in, out}, {out, in}} {
				go func() {
					_, _ = io.Copy(pair[0], pair[1])
					_ = pair[0].Close()
				}()
			}
		}
	}()
}

const testRedisDB = "8" // internal/bus/redis uses 9

// testRedis talks to the database of the dev Redis that only this package uses.
func testRedis(t *testing.T) *goredis.Client {
	t.Helper()
	o, err := goredis.ParseURL(testRedisURL)
	if err != nil {
		t.Fatal(err)
	}
	c := goredis.NewClient(o)
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// cleanRedis removes what a test left behind.
func cleanRedis(t *testing.T) {
	t.Helper()
	c := testRedis(t)
	t.Cleanup(func() {
		ctx := context.Background()
		for key := range c.Scan(ctx, 0, "ztg:*", 1000).Iterator().Vals(ctx) {
			if err := c.Del(ctx, key).Err(); err != nil {
				t.Error(fmt.Errorf("clean up: %w", err))
			}
		}
	})
}
