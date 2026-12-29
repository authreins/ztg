package runtime

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	goredis "github.com/redis/go-redis/v9"

	"github.com/authreins/ztg/internal/auth"
	"github.com/authreins/ztg/internal/bus/redis"
	"github.com/authreins/ztg/internal/engine"
	"github.com/authreins/ztg/internal/policy"
	"github.com/authreins/ztg/internal/proxy"
	"github.com/authreins/ztg/internal/secrets"
	"github.com/authreins/ztg/pkg/contracts"
	"github.com/authreins/ztg/pkg/ext"
)

// These tests run a whole runtime with a real Redis and real MCP clients and servers. They play
// the part of ztg-control themselves.

const canary = "sk_canary_4eC39HqLyjWDarjtT1zdp7dc"

const shopPack = `version: 1
name: p
connector: shop
rules:
  - {id: all, category: access_surface, effect: ALLOW, tools: [look, buy, pay]}
  - {id: ask, category: hitl_escalation, effect: REQUIRE_APPROVAL, tools: [pay]}
quotas:
  - {id: rate, tools: [buy], window: 1h, max_calls: 3}
`

const shopProfile = `version: 1
name: shop
kind: mcp
idempotency: {strategy: none}
operations:
  - {tool: look, action_class: read}
  - {tool: buy, action_class: write}
  - {tool: pay, action_class: write}
`

func redisURL() string { return cmp.Or(os.Getenv("ZTG_TEST_REDIS_URL"), "redis://127.0.0.1:56379/6") }

type lockedLog struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedLog) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

// plane stands in for ztg-control and for the connector's server.
type plane struct {
	*testing.T
	bus     *redis.Bus
	rdb     *goredis.Client
	keys    auth.Keys
	shop    *httptest.Server
	tools   []contracts.ApprovedTool
	log     lockedLog
	serial  int64 // of kill-switches
	mu      sync.Mutex
	calls   []string
	blocked chan struct{} // if set, the shop waits for it
}

type customer struct {
	id      contracts.TenantID
	slug    string
	agent   contracts.AgentID
	version int64
}

func newPlane(t *testing.T) *plane {
	t.Helper()
	t.Setenv("ZTG_SECRET_SHOP", canary)
	p := &plane{T: t}
	var err error
	if p.keys, err = auth.DeriveKeys(bytes.Repeat([]byte{9}, 32)); err != nil {
		t.Fatal(err)
	}
	if p.bus, err = redis.Open(redisURL()); err != nil {
		t.Fatal(err)
	}
	options, err := redis.ParseURL(redisURL())
	if err != nil {
		t.Fatal(err)
	}
	p.rdb = goredis.NewClient(options)
	t.Cleanup(func() { _ = p.bus.Close(); _ = p.rdb.Close() })

	server := mcp.NewServer(&mcp.Implementation{Name: "shop", Version: "1"}, nil)
	for _, name := range []string{"look", "buy", "pay"} {
		tool := &mcp.Tool{Name: name, InputSchema: map[string]any{"type": "object"}}
		server.AddTool(tool, func(_ context.Context, in *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			p.mu.Lock()
			p.calls = append(p.calls, in.Params.Name+string(in.Params.Arguments))
			blocked := p.blocked
			p.mu.Unlock()
			if blocked != nil {
				<-blocked
			}
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "did " + in.Params.Name}}}, nil
		})
		d, err := proxy.DefineTool(tool)
		if err != nil {
			t.Fatal(err)
		}
		p.tools = append(p.tools, contracts.ApprovedTool{Name: name, SHA256: d.SHA256})
	}
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{Stateless: true})
	p.shop = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+canary {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(p.shop.Close)
	return p
}

func (p *plane) called() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.calls)
}

func (p *plane) customer(slug string) *customer {
	p.Helper()
	c := &customer{id: contracts.NewTenantID(), slug: slug, agent: contracts.NewAgentID()}
	p.Cleanup(func() {
		ctx := context.WithoutCancel(p.Context())
		keys, err := p.rdb.Keys(ctx, "ztg:{"+c.id.String()+"}:*").Result()
		if err != nil || len(keys) == 0 {
			return
		}
		p.rdb.Del(ctx, keys...)
	})
	p.restore(c)
	p.publish(c, func(*policy.Source) {})
	return c
}

// restore marks the tenant as complete in Redis.
func (p *plane) restore(c *customer) {
	p.Helper()
	if err := p.bus.Restore(p.Context(), c.id, func(context.Context) ([]engine.PastCall, error) { return nil, nil }); err != nil {
		p.Fatal(err)
	}
}

func (p *plane) sign(c *customer, change func(*policy.Source)) contracts.SignedBundle {
	p.Helper()
	pack, err := policy.ParsePack([]byte(shopPack))
	if err != nil {
		p.Fatal(err)
	}
	c.version++
	src := policy.Source{
		TenantID: c.id, TenantSlug: c.slug, Version: c.version, IssuedAt: time.Now(), Lease: time.Hour,
		Connectors: []contracts.Connector{{
			Slug: "shop", Kind: contracts.ConnectorMCP, BaseURL: p.shop.URL, Secret: contracts.SecretRef{Provider: contracts.SecretLocalEnv, Name: "ZTG_SECRET_SHOP"}, Profile: shopProfile, Tools: p.tools,
		}},
		Agents: []policy.AgentSource{{ID: c.agent, Slug: "bot", CallerMode: contracts.CallerAutonomous, Packs: []*policy.Document{pack}}},
	}
	change(&src)
	b, err := policy.Build(src)
	if err != nil {
		p.Fatal(err)
	}
	s, err := policy.Sign(p.keys.Policy.Private(), b)
	if err != nil {
		p.Fatal(err)
	}
	return s
}

func (p *plane) publish(c *customer, change func(*policy.Source)) {
	p.Helper()
	if err := p.bus.PublishBundle(p.Context(), p.keys.Policy.Public().Key(), c.id, p.sign(c, change)); err != nil {
		p.Fatal(err)
	}
}

func (p *plane) killSwitch(c *customer, target engine.Target, on bool) {
	p.Helper()
	p.serial++
	if _, err := p.bus.SetKillSwitch(p.Context(), c.id, engine.KillSwitch{Target: target, On: on}, p.serial); err != nil {
		p.Fatal(err)
	}
}

func (p *plane) token(c *customer) (string, contracts.TokenID) {
	p.Helper()
	token, id, err := auth.Mint(p.keys.JWT, auth.Grant{Tenant: c.id, Agent: c.agent, Subject: "user", Trigger: contracts.TriggerInteractive, MaxTTL: auth.DefaultTTL}, time.Now())
	if err != nil {
		p.Fatal(err)
	}
	return token, id
}

func (p *plane) config() Config {
	return Config{RedisURL: redisURL(), Keys: p.keys.Public(), AllowPrivateUpstreams: true, pollPause: time.Hour, hold: 5 * time.Second}
}

// run starts a runtime. stop is called at the end of the test, or earlier.
func (p *plane) run(cfg Config) (url string, stop func()) {
	p.Helper()
	app, err := NewRuntimeApp(p.Context(), cfg, ext.Defaults().Runtime, slog.New(slog.NewTextHandler(&p.log, nil)))
	if err != nil {
		p.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		p.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { defer app.Close(); done <- app.serve(ctx, l) }()
	stop = sync.OnceFunc(func() {
		cancel()
		if err := <-done; err != nil {
			p.Errorf("serve = %v", err)
		}
		if strings.Contains(p.log.String(), "canary") {
			p.Errorf("the log shows the key:\n%s", p.log.String())
		}
	})
	p.Cleanup(stop)
	return "http://" + l.Addr().String(), stop
}

func (p *plane) eventually(what string, ok func() bool) {
	p.Helper()
	for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			p.Fatalf("waited too long until %s; log:\n%s", what, p.log.String())
		}
	}
}

func (p *plane) ready(url string) {
	p.Helper()
	p.eventually("the runtime is ready (Redis is needed: `make dev-up`)", func() bool {
		res, err := http.Get(url + "/healthz")
		if err != nil {
			return false
		}
		_ = res.Body.Close()
		return res.StatusCode == http.StatusOK
	})
}

type bearer string

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+string(b))
	return http.DefaultTransport.RoundTrip(r)
}

func (p *plane) client(url string, c *customer, token string) (*mcp.ClientSession, error) {
	return mcp.NewClient(&mcp.Implementation{Name: "agent", Version: "1"}, nil).Connect(p.Context(), &mcp.StreamableClientTransport{
		Endpoint: url + "/t/" + c.slug + "/a/bot/mcp", HTTPClient: &http.Client{Transport: bearer(token)}, MaxRetries: -1,
	}, nil)
}

func (p *plane) agent(url string, c *customer) *mcp.ClientSession {
	p.Helper()
	token, _ := p.token(c)
	s, err := p.client(url, c, token)
	if err != nil {
		p.Fatal(err)
	}
	return s
}

// call returns "" and the upstream's text, or the status of ZTG.
func (p *plane) call(s *mcp.ClientSession, tool string, args any) (contracts.DenyStatus, string) {
	res, err := s.CallTool(p.Context(), &mcp.CallToolParams{Name: "shop__" + tool, Arguments: args})
	if err != nil {
		return "ERROR", err.Error()
	}
	said := res.Content[0].(*mcp.TextContent).Text
	var d contracts.GracefulDenyPayload
	if res.IsError && json.Unmarshal([]byte(said), &d) == nil {
		return d.Status, said
	}
	return "", said
}

func (p *plane) want(what string, got, want any) {
	p.Helper()
	if fmt.Sprint(got) != fmt.Sprint(want) {
		p.Errorf("%s = %v, want %v", what, got, want)
	}
}

func TestRuntimeFromEndToEnd(t *testing.T) {
	p := newPlane(t)
	c := p.customer("acme")
	url, _ := p.run(p.config())
	p.ready(url)
	other, _ := p.run(p.config())
	p.ready(other)

	s := p.agent(url, c)
	list, err := s.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range list.Tools {
		names = append(names, tool.Name)
	}
	p.want("tools", names, []string{"shop__buy", "shop__look", "shop__pay"})

	// The quota is shared by all runtimes.
	s2 := p.agent(other, c)
	for i, session := range []*mcp.ClientSession{s, s2, s, s2} {
		status, said := p.call(session, "buy", map[string]any{"n": i})
		if i < 3 {
			p.want("buy", []any{status, said}, []any{"", "did buy"})
		} else {
			p.want("the fourth", status, contracts.StatusQuotaExceeded)
		}
	}
	p.want("calls", p.called(), []string{`buy{"n":0}`, `buy{"n":1}`, `buy{"n":2}`})

	// Another tenant's agent has the same slug, but not the same token.
	stranger := p.customer("other")
	token, _ := p.token(stranger)
	if _, err := p.client(url, c, token); err == nil {
		t.Error("a token of another tenant was accepted")
	}
	if _, err := p.client(url, stranger, token); err != nil {
		t.Errorf("the same token at its own address: %v", err)
	}
}

func TestRuntimeApproval(t *testing.T) {
	p := newPlane(t)
	c := p.customer("acme")
	url, stop := p.run(p.config())
	p.ready(url)
	s := p.agent(url, c)

	decide := func(amount int, approved bool) { t.Helper(); p.decide(c, fmt.Sprintf(`"n":%d}`, amount), approved) }
	type answer struct {
		status contracts.DenyStatus
		said   string
	}
	pay := func(amount int) chan answer {
		ch := make(chan answer, 1)
		go func() {
			status, said := p.call(s, "pay", map[string]any{"n": amount})
			ch <- answer{status, said}
		}()
		return ch
	}
	waiting := pay(1)
	decide(1, true)
	p.want("approved while it waits", <-waiting, answer{"", "did pay"})
	waiting = pay(2)
	decide(2, false)
	p.want("denied", (<-waiting).status, contracts.StatusApprovalDenied)

	// A runtime that stops tells the agent to ask again, and another one goes on.
	waiting = pay(3)
	p.eventually("it waits", func() bool { return strings.Contains(p.redacted(c), `"n":3}`) })
	began := time.Now()
	stop()
	got := <-waiting
	if got.status != contracts.StatusPendingApproval || time.Since(began) > 4*time.Second {
		t.Errorf("at the end = %+v after %s", got, time.Since(began))
	}
	decide(3, true)
	url, _ = p.run(p.config())
	p.ready(url)
	s = p.agent(url, c)
	p.want("the retry", <-pay(3), answer{"", "did pay"})
	p.want("calls", p.called(), []string{`pay{"n":1}`, `pay{"n":3}`})
}

// state is what Redis says about the reservation of a call.
func (p *plane) state(c *customer, id contracts.ReservationID) string {
	p.Helper()
	states, err := p.bus.States(p.Context(), c.id, []contracts.ReservationID{id})
	if err != nil {
		p.Fatal(err)
	}
	name, _ := states[id].MarshalText()
	return string(name)
}

// TestApprovedAfterTheClientLeft approves a call that nobody waits for anymore. The approval is
// for the next identical call, and only for one.
func TestApprovedAfterTheClientLeft(t *testing.T) {
	p := newPlane(t)
	c := p.customer("acme")
	url, _ := p.run(p.config())
	p.ready(url)
	s := p.agent(url, c)
	ctx, leave := context.WithCancel(t.Context())
	left := make(chan error, 1)
	go func() {
		_, err := s.CallTool(ctx, &mcp.CallToolParams{Name: "shop__pay", Arguments: map[string]any{"n": 1}})
		left <- err
	}()
	e := p.asked(c, `"n":1}`)
	leave()
	if <-left == nil {
		t.Error("the client got an answer")
	}
	time.Sleep(500 * time.Millisecond) // the runtime notices
	p.answer(c, e, true)
	time.Sleep(500 * time.Millisecond)
	p.want("sent by the approval alone", p.called(), []string{})
	p.want("still set aside", p.state(c, e.Reservation.ID), "RESERVED")
	s = p.agent(url, c)
	status, said := p.call(s, "pay", map[string]any{"n": 1})
	p.want("the same call again", []any{status, said, p.state(c, e.Reservation.ID)}, []any{"", "did pay", "COMMITTED"})
	p.want("sent", p.called(), []string{`pay{"n":1}`})

	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	if _, err := s.CallTool(ctx, &mcp.CallToolParams{Name: "shop__pay", Arguments: map[string]any{"n": 1}}); err == nil {
		t.Error("one approval was enough for two calls")
	}
	p.want("sent in the end", len(p.called()), 1)
}

// TestRuntimeRefusesOldPolicy publishes a policy as it was before it had the tenant's slug.
func TestRuntimeRefusesOldPolicy(t *testing.T) {
	p := newPlane(t)
	c := p.customer("acme")
	b, err := policy.Open(p.keys.Policy.Public().Key(), p.sign(c, func(*policy.Source) {}))
	if err != nil {
		t.Fatal(err)
	}
	b.TenantSlug = ""
	s, err := policy.Sign(p.keys.Policy.Private(), b)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.bus.PublishBundle(t.Context(), p.keys.Policy.Public().Key(), c.id, s); err != nil {
		t.Fatal(err)
	}
	url, _ := p.run(p.config())
	p.ready(url)
	token, _ := p.token(c)
	for _, path := range []string{"/mcp", "/http/shop/v1/items"} {
		r, err := http.NewRequestWithContext(t.Context(), "POST", url+"/t/acme/a/bot"+path, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Authorization", "Bearer "+token)
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if res.StatusCode != 503 || !strings.Contains(string(body), "POLICY_UNAVAILABLE") || !strings.Contains(string(body), "older version of ZTG") {
			t.Errorf("%s = %d %s", path, res.StatusCode, body)
		}
	}
	if !strings.Contains(p.log.String(), "publish it again") {
		t.Error("the log does not say what to do")
	}
	p.publish(c, func(*policy.Source) {})
	p.eventually("it works after publishing", func() bool { return p.post(url+"/t/acme/a/bot/mcp", token) != 503 })
	p.want("calls before that", len(p.called()), 0)
	status, said := p.call(p.agent(url, c), "look", nil)
	p.want("a call after that", []any{status, said}, []any{"", "did look"})
}

// asked waits for the request to approve a call whose arguments have this text.
func (p *plane) asked(c *customer, args string) (e contracts.AuditEvent) {
	p.Helper()
	p.eventually("the console hears of the request", func() bool {
		entries, err := p.rdb.XRevRange(p.Context(), "ztg:audit:stream", "+", "-").Result()
		if err != nil {
			p.Fatal(err)
		}
		for _, m := range entries {
			for _, v := range m.Values {
				text, _ := v.(string)
				var got contracts.AuditEvent
				if json.Unmarshal([]byte(text), &got) == nil && got.TenantID == c.id && got.Approval != nil && got.Approval.State == contracts.ApprovalPending && strings.Contains(string(got.RedactedArgs), args) {
					e = got
					return true
				}
			}
		}
		return false
	})
	return e
}

// decide answers the request that is open for a call whose arguments have this text.
func (p *plane) decide(c *customer, args string, approved bool) {
	p.Helper()
	p.answer(c, p.asked(c, args), approved)
}

func (p *plane) answer(c *customer, e contracts.AuditEvent, approved bool) {
	p.Helper()
	d := engine.Decision{ID: e.Approval.ID, Approved: approved}
	if approved {
		var err error
		if d.Permit, err = auth.SignPermit(p.keys.HITL, auth.Permit{
			Tenant: c.id, Approval: e.Approval.ID, Reservation: e.Reservation.ID, Agent: c.agent, Connector: e.Connector, Tool: e.Tool, ArgsSHA256: e.ArgsSHA256, ExpiresAt: e.Approval.ExpiresAt,
		}); err != nil {
			p.Fatal(err)
		}
	}
	if err := p.bus.Decide(p.Context(), c.id, d); err != nil {
		p.Fatal(err)
	}
}

// redacted returns the audited arguments of a tenant's calls.
func (p *plane) redacted(c *customer) string {
	entries, err := p.rdb.XRevRange(p.Context(), "ztg:audit:stream", "+", "-").Result()
	if err != nil {
		p.Fatal(err)
	}
	var all strings.Builder
	for _, m := range entries {
		if s := fmt.Sprint(m.Values); strings.Contains(s, c.id.String()) {
			all.WriteString(s)
		}
	}
	return all.String()
}

func TestRuntimeFollowsChanges(t *testing.T) {
	p := newPlane(t)
	c := p.customer("acme")
	url, _ := p.run(p.config()) // polls only once an hour
	p.ready(url)
	s := p.agent(url, c)
	look := func() contracts.DenyStatus { status, _ := p.call(s, "look", nil); return status }
	p.want("at first", look(), "")

	p.publish(c, func(src *policy.Source) { src.Agents[0].Packs = nil })
	p.eventually("a new policy arrives", func() bool { return look() == contracts.StatusPolicyDenied })
	p.publish(c, func(*policy.Source) {})
	p.eventually("the next one arrives", func() bool { return look() == "" })

	for _, target := range []engine.Target{engine.TargetTenant(), engine.TargetAgent(c.agent)} {
		p.killSwitch(c, target, true)
		p.eventually("the kill-switch arrives", func() bool { return look() == contracts.StatusAgentRevoked })
		p.killSwitch(c, target, false)
		p.eventually("the kill-switch is off", func() bool { return look() == "" })
	}
	token, id := p.token(c)
	revoked, err := p.client(url, c, token)
	if err != nil {
		t.Fatal(err)
	}
	p.killSwitch(c, engine.TargetToken(c.agent, id), true)
	p.eventually("the token is revoked", func() bool { status, _ := p.call(revoked, "look", nil); return status == contracts.StatusAgentRevoked })
	p.want("another token", look(), "")

	// The agent is renamed, so its old address leads nowhere.
	p.publish(c, func(src *policy.Source) { src.Agents[0].Slug = "robot" })
	p.eventually("the old address is gone", func() bool { return look() == "ERROR" })
}

// TestRuntimePolls loses the announcements of changes, which only the poll can make good.
func TestRuntimePolls(t *testing.T) {
	p := newPlane(t)
	c := p.customer("acme")
	cfg := p.config()
	cfg.pollPause = 100 * time.Millisecond
	url, _ := p.run(cfg)
	p.ready(url)
	s := p.agent(url, c)
	look := func() contracts.DenyStatus { status, _ := p.call(s, "look", nil); return status }
	p.want("at first", look(), "")

	bundle, err := json.Marshal(p.sign(c, func(src *policy.Source) { src.Agents[0].Packs = nil }))
	if err != nil {
		t.Fatal(err)
	}
	prefix := "ztg:{" + c.id.String() + "}:"
	if err := p.rdb.HSet(t.Context(), prefix+"bundle:latest", "bundle", bundle).Err(); err != nil {
		t.Fatal(err)
	}
	p.eventually("the policy arrives", func() bool { return look() == contracts.StatusPolicyDenied })
	if err := p.rdb.HSet(t.Context(), prefix+"revoked", "tenant", 1).Err(); err != nil {
		t.Fatal(err)
	}
	if err := p.rdb.HSet(t.Context(), prefix+"revoked:version", "tenant", 5).Err(); err != nil {
		t.Fatal(err)
	}
	p.eventually("the kill-switch arrives", func() bool { return look() == contracts.StatusAgentRevoked })

	// What a runtime knows outlives a loss of all data.
	keys, err := p.rdb.Keys(t.Context(), prefix+"*").Result()
	if err != nil {
		t.Fatal(err)
	}
	if err := p.rdb.Del(t.Context(), keys...).Err(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	p.want("after the loss", look(), contracts.StatusAgentRevoked)
}

func TestRuntimeColdStart(t *testing.T) {
	p := newPlane(t)
	c := p.customer("acme")
	p.killSwitch(c, engine.TargetAgent(c.agent), true)
	url, _ := p.run(p.config())
	p.ready(url)
	// The switch was thrown before this runtime started.
	status, _ := p.call(p.agent(url, c), "look", nil)
	p.want("a revoked agent", status, contracts.StatusAgentRevoked)

	// Without the marker nobody knows which switches are missing.
	lost := p.customer("lost")
	if err := p.rdb.Del(t.Context(), "ztg:{"+lost.id.String()+"}:coord:ready").Err(); err != nil {
		t.Fatal(err)
	}
	token, _ := p.token(lost)
	if _, err := p.client(url, lost, token); err == nil {
		t.Error("a tenant without its kill-switches was served")
	}
	p.restore(lost)
	if _, err := p.client(url, lost, token); err != nil {
		t.Errorf("after the restore: %v", err)
	}

	// A tenant with no policy, and one whose policy somebody else has signed.
	empty := &customer{id: contracts.NewTenantID(), slug: "empty", agent: contracts.NewAgentID()}
	p.restore(empty)
	forged := p.customer("forged")
	mine := p.keys
	var err error
	if p.keys, err = auth.DeriveKeys(bytes.Repeat([]byte{1}, 32)); err != nil {
		t.Fatal(err)
	}
	bundle, err := json.Marshal(p.sign(forged, func(*policy.Source) {}))
	if err != nil {
		t.Fatal(err)
	}
	p.keys = mine
	if err := p.rdb.HSet(t.Context(), "ztg:{"+forged.id.String()+"}:bundle:latest", "bundle", bundle).Err(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []*customer{empty, forged} {
		token, _ := p.token(bad)
		res := p.post(url+"/t/"+bad.slug+"/a/bot/mcp", token)
		p.want(bad.slug, res, 503)
	}
	p.rdb.Del(t.Context(), "ztg:{"+empty.id.String()+"}:coord:ready")
}

func (p *plane) post(url, token string) int {
	p.Helper()
	r, err := http.NewRequestWithContext(p.Context(), http.MethodPost, url, strings.NewReader("{}"))
	if err != nil {
		p.Fatal(err)
	}
	r.Header.Set("Authorization", "Bearer "+token)
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		p.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, res.Body)
	_ = res.Body.Close()
	return res.StatusCode
}

// TestRuntimeStopsGently lets a write finish that is on its way.
func TestRuntimeStopsGently(t *testing.T) {
	p := newPlane(t)
	c := p.customer("acme")
	p.blocked = make(chan struct{})
	url, stop := p.run(p.config())
	p.ready(url)
	s := p.agent(url, c)
	answer := make(chan string, 1)
	go func() { _, said := p.call(s, "buy", nil); answer <- said }()
	p.eventually("the shop has the call", func() bool { return len(p.called()) == 1 })
	stopped := make(chan struct{})
	go func() { stop(); close(stopped) }()
	select {
	case <-stopped:
		t.Error("the runtime did not wait")
	case <-time.After(200 * time.Millisecond):
	}
	close(p.blocked)
	p.want("answer", <-answer, "did buy")
	<-stopped
	if got := p.redacted(c); !strings.Contains(got, "COMMITTED") {
		t.Errorf("the call was not settled: %s", got)
	}
}

// TestRuntimeStopsWithoutClient is about a write whose client is gone, so that no request keeps
// the server open.
func TestRuntimeStopsWithoutClient(t *testing.T) {
	p := newPlane(t)
	c := p.customer("acme")
	p.blocked = make(chan struct{})
	url, stop := p.run(p.config())
	p.ready(url)
	s := p.agent(url, c)
	ctx, cancel := context.WithCancel(t.Context())
	left := make(chan struct{})
	go func() {
		defer close(left)
		_, _ = s.CallTool(ctx, &mcp.CallToolParams{Name: "shop__buy"})
	}()
	p.eventually("the shop has the call", func() bool { return len(p.called()) == 1 })
	cancel()
	<-left
	stopped := make(chan struct{})
	go func() { stop(); close(stopped) }()
	select {
	case <-stopped:
		t.Error("the runtime did not wait")
	case <-time.After(2 * streamWait): // its other work has ended by then
	}
	close(p.blocked)
	<-stopped
	if got := p.redacted(c); !strings.Contains(got, "COMMITTED") {
		t.Errorf("the call was not settled: %s", got)
	}
}

func TestRuntimeWithoutRedis(t *testing.T) {
	p := newPlane(t)
	c := p.customer("acme")
	cfg := p.config()
	cfg.RedisURL = "redis://127.0.0.1:1/0"
	url, _ := p.run(cfg)
	token, _ := p.token(c)
	p.eventually("it answers", func() bool { return p.post(url+"/t/acme/a/bot/mcp", token) == 503 })
	res, err := http.Get(url + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	p.want("health", res.StatusCode, 503)
	p.want("a bad token", p.post(url+"/t/acme/a/bot/mcp", "x"), 401)
}

func TestConfigFromEnv(t *testing.T) {
	keys, err := auth.DeriveKeys(bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	good := map[string]string{"ZTG_REDIS_URL": "redis://:" + canary + "@localhost:6379/0", "ZTG_RUNTIME_KEYS": keys.Public().String()}
	read := func(change map[string]string) (Config, error) {
		return ConfigFromEnv(func(name string) string {
			if v, ok := change[name]; ok {
				return v
			}
			return good[name]
		})
	}
	cfg, err := read(nil)
	if err != nil || cfg.ListenAddr != ":8443" || cfg.AllowPrivateUpstreams || cfg.Keys.JWT.ID != keys.JWT.ID {
		t.Errorf("config = %+v, %v", cfg, err)
	}
	if text := fmt.Sprintf("%v %+v %#v", cfg, cfg, cfg); strings.Contains(text, "canary") {
		t.Errorf("printed: %s", text)
	}
	if cfg, err := read(map[string]string{"ZTG_RUNTIME_LISTEN_ADDR": "127.0.0.1:1", "ALLOW_PRIVATE_UPSTREAMS": "true"}); err != nil || cfg.ListenAddr != "127.0.0.1:1" || !cfg.AllowPrivateUpstreams {
		t.Errorf("config = %v, %v", cfg.ListenAddr, err)
	}
	for name, value := range map[string]string{"ZTG_REDIS_URL": canary, "ZTG_RUNTIME_KEYS": canary, "ALLOW_PRIVATE_UPSTREAMS": "yes", "ZTG_MASTER_KEY": canary} {
		if _, err := read(map[string]string{name: value}); err == nil || !strings.Contains(err.Error(), name) || strings.Contains(err.Error(), "canary") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// idle returns a runtime that does not follow any changes by itself.
func (p *plane) idle() *state {
	p.Helper()
	app, err := NewRuntimeApp(p.Context(), p.config(), ext.Defaults().Runtime, slog.New(slog.NewTextHandler(&p.log, nil)))
	if err != nil {
		p.Fatal(err)
	}
	p.Cleanup(app.Close)
	return app.state
}

// afterRead calls then once, right after Redis has answered the first question for kill-switches.
type afterRead struct{ then func() }

func (h *afterRead) DialHook(next goredis.DialHook) goredis.DialHook          { return next }
func (h *afterRead) ProcessHook(next goredis.ProcessHook) goredis.ProcessHook { return next }
func (h *afterRead) ProcessPipelineHook(next goredis.ProcessPipelineHook) goredis.ProcessPipelineHook {
	return func(ctx context.Context, cmds []goredis.Cmder) error {
		err := next(ctx, cmds)
		if h.then != nil && slices.ContainsFunc(cmds, func(c goredis.Cmder) bool { return c.Name() == "hgetall" }) {
			then := h.then
			h.then = nil
			then()
		}
		return err
	}
}

// TestLoadingATenant is about changes that arrive in the middle of it.
func TestLoadingATenant(t *testing.T) {
	p := newPlane(t)
	c := p.customer("acme")
	s := p.idle()
	if _, err := s.policyOf(t.Context(), c.id); !errors.Is(err, errStarting) {
		t.Errorf("before the streams are followed = %v", err)
	}
	close(s.listening)
	s.bus = redis.NewBus(p.rdb)
	p.rdb.AddHook(&afterRead{then: func() {
		p.killSwitch(c, engine.TargetTenant(), true)
		if err := s.applySwitch(t.Context(), redis.Change{Tenant: c.id, Version: p.serial, KillSwitch: &engine.KillSwitch{Target: engine.TargetTenant(), On: true}}); err != nil {
			t.Error(err)
		}
	}})
	if _, err := s.policyOf(t.Context(), c.id); err != nil {
		t.Fatal(err)
	}
	if err := s.revocations.Check(c.id, c.agent, contracts.NewTokenID()); !errors.Is(err, engine.ErrRevoked) {
		t.Errorf("the kill-switch was lost: %v", err)
	}

	// What it knows already is no error, and neither is something older.
	old := p.sign(c, func(*policy.Source) {})
	p.publish(c, func(*policy.Source) {})
	if err := s.loadPolicy(t.Context(), c.id, s.tenants[c.id]); err != nil {
		t.Error(err)
	}
	if err := s.loadPolicy(t.Context(), c.id, s.tenants[c.id]); err != nil {
		t.Errorf("the same policy again = %v", err)
	}
	bundle, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.rdb.HSet(t.Context(), "ztg:{"+c.id.String()+"}:bundle:latest", "bundle", bundle).Err(); err != nil {
		t.Fatal(err)
	}
	if err := s.loadPolicy(t.Context(), c.id, s.tenants[c.id]); err != nil {
		t.Errorf("an older policy = %v", err)
	}
	p.want("version", s.tenants[c.id].Version(), c.version)

	// Somebody else's policy is an error that the log shows.
	mine := p.keys
	if p.keys, err = auth.DeriveKeys(bytes.Repeat([]byte{1}, 32)); err != nil {
		t.Fatal(err)
	}
	if bundle, err = json.Marshal(p.sign(c, func(*policy.Source) {})); err != nil {
		t.Fatal(err)
	}
	p.keys = mine
	if err := p.rdb.HSet(t.Context(), "ztg:{"+c.id.String()+"}:bundle:latest", "bundle", bundle).Err(); err != nil {
		t.Fatal(err)
	}
	if err := s.loadPolicy(t.Context(), c.id, s.tenants[c.id]); err == nil {
		t.Error("a forged policy was no error")
	}
}

// TestLoginsAreForgotten checks that a role is not used any longer once a connector may have lost it.
func TestLoginsAreForgotten(t *testing.T) {
	p := newPlane(t)
	c := p.customer("acme")
	s := p.idle()
	close(s.listening)
	assumed := 0
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Amz-Target") != "" {
			w.Header().Set("Content-Type", "application/x-amz-json-1.1")
			_, _ = io.WriteString(w, `{"SecretString": "the-key"}`)
			return
		}
		assumed++
		w.Header().Set("Content-Type", "text/xml")
		_, _ = fmt.Fprintf(w, `<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>A</AccessKeyId><SecretAccessKey>s</SecretAccessKey>
			<SessionToken>t</SessionToken><Expiration>%s</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>`, time.Now().Add(15*time.Minute).UTC().Format(time.RFC3339))
	}))
	t.Cleanup(fake.Close)
	s.secrets[contracts.SecretAWS] = secrets.NewAWS(aws.Config{Region: "us-east-1", BaseEndpoint: &fake.URL, Credentials: aws.AnonymousCredentials{}})
	resolve := func(when string, want int) {
		t.Helper()
		if _, err := s.secrets.Resolve(t.Context(), c.id, contracts.SecretRef{
			Provider: contracts.SecretAWS, Name: "arn:aws:secretsmanager:us-east-1:123456789012:secret:shop-AbCdEf", Settings: map[string]string{"role_arn": "arn:aws:iam::123456789012:role/ztg"}, ExternalID: "x",
		}); err != nil {
			t.Fatal(err)
		}
		if assumed != want {
			t.Errorf("%s: %d logins, want %d", when, assumed, want)
		}
	}
	load := func() {
		t.Helper()
		if _, err := s.policyOf(t.Context(), c.id); err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(s.loadSwitches(t.Context(), c.id), s.loadPolicy(t.Context(), c.id, s.tenants[c.id])); err != nil {
			t.Fatal(err)
		}
	}
	load()
	resolve("first", 1)
	load()
	resolve("nothing new", 1)
	p.publish(c, func(*policy.Source) {})
	load()
	resolve("after a new policy", 2)
	turn := func(on bool) {
		t.Helper()
		p.serial++
		if err := s.applySwitch(t.Context(), redis.Change{Tenant: c.id, Version: p.serial, KillSwitch: &engine.KillSwitch{Target: engine.TargetTenant(), On: on}}); err != nil {
			t.Fatal(err)
		}
	}
	turn(true)
	resolve("after a kill-switch", 3)
	turn(false)
	resolve("after it is off", 3)
	p.killSwitch(c, engine.TargetTenant(), true)
	load()
	resolve("after a kill-switch that only the poll has seen", 4)
	p.killSwitch(c, engine.TargetTenant(), false)
	load()
	resolve("after that is off", 4)
}

func TestSharedRuntimeStaysOutOfPrivateNetworks(t *testing.T) {
	p := newPlane(t)
	log := slog.New(slog.DiscardHandler)
	if _, err := NewRuntimeApp(t.Context(), p.config(), ext.RuntimeHooks{}, log); err == nil {
		t.Error("a shared runtime allows private upstreams")
	}
	cfg := p.config()
	cfg.AllowPrivateUpstreams = false
	app, err := NewRuntimeApp(t.Context(), cfg, ext.RuntimeHooks{}, log)
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	res, err := app.gateway.Client.Get(p.shop.URL)
	if err == nil {
		_ = res.Body.Close()
		t.Error("it connects to a private address")
	}
	if secret, err := app.gateway.Secrets.Resolve(t.Context(), contracts.NewTenantID(), contracts.SecretRef{Provider: contracts.SecretLocalEnv, Name: "ZTG_SECRET_SHOP"}); err == nil {
		t.Errorf("a tenant can read the server's environment: %q", secret)
	}
}
