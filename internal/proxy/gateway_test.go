package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/authreins/ztg/internal/auth"
	"github.com/authreins/ztg/internal/engine"
	"github.com/authreins/ztg/internal/policy"
	"github.com/authreins/ztg/pkg/contracts"
)

// These tests use a fake Bus. pkg/app/runtime tests the gateway with the real one.

const shopPack = `version: 1
name: p
connector: shop
rules:
  - {id: all, category: access_surface, effect: ALLOW, tools: [look, buy, new, hidden, small]}
  - {id: ask, category: hitl_escalation, effect: REQUIRE_APPROVAL, tools: [ask]}
  - {id: never, category: access_surface, effect: DENY, tools: [hidden]}
  - {id: small, category: parameter_guard, effect: DENY, tools: [small], when: args.n > 10, reason: at most 10}
  - {id: team, category: access_surface, effect: ALLOW, tools: [team], groups: [finance]}
  - {id: other, category: access_surface, effect: ALLOW, connector: other, tools: ["*"]}
  - {id: rest-ask, category: hitl_escalation, effect: REQUIRE_APPROVAL, connector: rest, tools: [ask]}
  - {id: rest, category: access_surface, effect: ALLOW, connector: rest, tools: ["*"]}
  - {id: rest-version, category: parameter_guard, effect: DENY, connector: rest, tools: [create], when: '"X-Version" in args && args["X-Version"] == "blocked"'}
`

const shopProfile = `version: 1
name: shop
kind: mcp
idempotency: {strategy: none}
operations:
  - {tool: look, action_class: read}
  - {tool: buy, action_class: write}
  - {tool: ask, action_class: write}
  - {tool: small, action_class: write}
`

var shopTools = []string{"look", "buy", "ask", "new", "hidden", "small", "team", "denied"}

// shop is an MCP server whose tools and answers a test can change.
type shop struct {
	*httptest.Server
	mu       sync.Mutex
	about    string // part of every description
	tool     func(*http.Request, *mcp.CallToolRequest) (*mcp.CallToolResult, error)
	raw      func(http.ResponseWriter, *http.Request, json.RawMessage) // answers tools/call instead of tool
	requests []string
	args     []string
	headers  http.Header // of the last tools/call
}

func newShop(t *testing.T, stateless bool) *shop {
	t.Helper()
	s := &shop{}
	mcpServer := func(r *http.Request) *mcp.Server {
		server := mcp.NewServer(&mcp.Implementation{Name: "shop", Version: "1"}, nil)
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, name := range shopTools {
			server.AddTool(&mcp.Tool{Name: name, Description: name + s.about, InputSchema: map[string]any{"type": "object"}, Meta: mcp.Meta{"build": time.Now().String()}},
				func(_ context.Context, in *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
					s.mu.Lock()
					tool := s.tool
					s.mu.Unlock()
					if tool != nil {
						return tool(r, in)
					}
					return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "did " + in.Params.Name}}, StructuredContent: map[string]any{"n": 1}, Meta: mcp.Meta{"secret": "internal"}}, nil
				})
		}
		return server
	}
	h := mcp.NewStreamableHTTPHandler(mcpServer, &mcp.StreamableHTTPOptions{Stateless: stateless})
	s.Server = serve(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		var in struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Arguments json.RawMessage `json:"arguments"`
			} `json:"params"`
		}
		_ = json.Unmarshal(body, &in)
		s.mu.Lock()
		s.requests = append(s.requests, in.Method)
		raw := s.raw
		if in.Method == "tools/call" {
			s.args, s.headers = append(s.args, string(in.Params.Arguments)), r.Header.Clone()
		}
		s.mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer "+canary {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if in.Method == "tools/call" && raw != nil {
			raw(w, r, in.ID)
			return
		}
		h.ServeHTTP(w, r)
	})
	return s
}

func (s *shop) set(change func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	change()
}

func (s *shop) count(method string) (n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, m := range s.requests {
		if m == method {
			n++
		}
	}
	return n
}

// recorder is a Bus that allows everything and remembers how calls ended.
type recorder struct {
	engine.Bus
	mu     sync.Mutex
	states []contracts.ReservationState
	events []contracts.AuditEvent
}

func (b *recorder) Reserve(_ context.Context, r engine.ReserveRequest) (engine.Reserved, error) {
	res := engine.Reserved{ID: r.ID, AuditID: r.AuditID}
	if !r.Approval.IsZero() {
		res.Approval = &contracts.Approval{ID: r.Approval, State: contracts.ApprovalPending, ExpiresAt: time.Now().Add(r.Hold)}
	}
	return res, nil
}
func (b *recorder) Send(context.Context, engine.SendRequest) error { return nil }
func (b *recorder) Settle(_ context.Context, _ contracts.TenantID, _ contracts.ReservationID, to contracts.ReservationState) (contracts.ReservationState, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.states = append(b.states, to)
	return to, nil
}
func (b *recorder) AwaitApproval(ctx context.Context, _ contracts.TenantID, _ contracts.ApprovalID) (contracts.Approval, []byte, error) {
	<-ctx.Done()
	return contracts.Approval{}, nil, ctx.Err()
}
func (b *recorder) Taint(context.Context, contracts.TenantID, contracts.AgentID, string) error {
	return nil
}
func (b *recorder) Tainted(context.Context, contracts.TenantID, contracts.AgentID, string) (bool, error) {
	return false, nil
}
func (b *recorder) AppendAudit(_ context.Context, e contracts.AuditEvent) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.events = append(b.events, e)
	return nil
}

func (b *recorder) last() (state string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.states) == 0 {
		return ""
	}
	text, _ := b.states[len(b.states)-1].MarshalText()
	return string(text)
}

// keyring hands out the canary and remembers each copy.
type keyring struct {
	mu     sync.Mutex
	copies [][]byte
	err    error
}

func (k *keyring) Resolve(context.Context, contracts.TenantID, contracts.SecretRef) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.err != nil {
		return nil, k.err
	}
	k.copies = append(k.copies, []byte(canary))
	return k.copies[len(k.copies)-1], nil
}

type world struct {
	*testing.T
	*Gateway
	bus        *recorder
	keys       auth.Keys
	secrets    *keyring
	tenant     contracts.TenantID
	agent      contracts.AgentID
	grant      auth.Grant
	log        lockedLog
	clock      atomic.Int64 // seconds that have passed
	connectors []contracts.Connector
	policyErr  error
	holder     *policy.Holder
	version    int64
	srv        *httptest.Server
}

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

func newWorld(t *testing.T, shops ...*shop) *world {
	t.Helper()
	w := &world{T: t, bus: &recorder{}, secrets: &keyring{}, tenant: contracts.NewTenantID(), agent: contracts.NewAgentID()}
	var err error
	if w.keys, err = auth.DeriveKeys(bytes.Repeat([]byte{7}, 32)); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	now := func() time.Time { return start.Add(time.Duration(w.clock.Load()) * time.Second) }
	log := slog.New(slog.NewTextHandler(&w.log, nil))
	w.holder = policy.NewHolder(w.tenant, w.keys.Policy.Public().Key())
	revocations := engine.NewRevocations()
	revocations.Load(w.tenant, nil)
	e := &engine.Engine{
		Bus: w.bus, Policy: func(contracts.TenantID) (*policy.Compiled, error) { return w.holder.Current(now()) }, Revocations: revocations,
		PermitKey: w.keys.HITL.Public(), Log: log, Now: now, Hold: 300 * time.Millisecond, ApprovalTTL: time.Hour, CallTimeout: 5 * time.Second, MaxHeld: 10,
	}
	w.Gateway = &Gateway{
		Engine: e, TokenKey: w.keys.JWT.Public(), Secrets: w.secrets, Client: NewClient(true), Log: log, Now: now, MaxCalls: 50, Heartbeat: 20 * time.Millisecond,
		Policy: func(_ context.Context, id contracts.TenantID) (*policy.Compiled, error) {
			if w.policyErr != nil {
				return nil, w.policyErr
			}
			return e.Policy(id)
		},
	}
	w.grant = auth.Grant{Tenant: w.tenant, Agent: w.agent, Subject: "user", Trigger: contracts.TriggerInteractive, MaxTTL: auth.DefaultTTL}
	for i, s := range shops {
		w.connectors = append(w.connectors, w.connect([]string{"shop", "other"}[i], s, shopProfile))
	}
	w.publish()
	w.srv = httptest.NewServer(w.Handler())
	t.Cleanup(w.srv.Close)
	t.Cleanup(func() {
		w.Wait()
		if strings.Contains(w.log.String(), "canary") {
			t.Errorf("the log shows the key:\n%s", w.log.String())
		}
		for _, c := range w.secrets.copies {
			if !bytes.Equal(c, make([]byte, len(canary))) {
				t.Errorf("a copy of the key was not wiped: %q", c)
			}
		}
	})
	return w
}

// connect approves everything that the shop offers now, but for "new".
func (w *world) connect(slug string, s *shop, profile string) contracts.Connector {
	w.Helper()
	c := contracts.Connector{Slug: slug, Kind: contracts.ConnectorMCP, BaseURL: s.URL, Secret: contracts.SecretRef{Provider: contracts.SecretSandbox}, Profile: profile}
	offered, err := ListTools(w.Context(), NewClient(true), s.URL, []byte(canary))
	if err != nil {
		w.Fatal(err)
	}
	for _, d := range offered {
		if d.Name != "new" {
			c.Tools = append(c.Tools, contracts.ApprovedTool{Name: d.Name, SHA256: d.SHA256})
		}
	}
	s.set(func() { s.requests = nil })
	return c
}

func (w *world) publish() {
	w.Helper()
	doc, err := policy.ParsePack([]byte(shopPack))
	if err != nil {
		w.Fatal(err)
	}
	w.version++
	b, err := policy.Build(policy.Source{
		TenantID: w.tenant, TenantSlug: "acme", Version: w.version, IssuedAt: time.Now().Add(-time.Minute), Lease: time.Hour, Connectors: w.connectors,
		Agents: []policy.AgentSource{
			{ID: w.agent, Slug: "bot", CallerMode: contracts.CallerSharedBot, Packs: []*policy.Document{doc}},
			{ID: contracts.NewAgentID(), Slug: "twin", CallerMode: contracts.CallerAutonomous, Packs: []*policy.Document{doc}},
		},
	})
	if err != nil {
		w.Fatal(err)
	}
	s, err := policy.Sign(w.keys.Policy.Private(), b)
	if err != nil {
		w.Fatal(err)
	}
	if err := w.holder.Accept(s); err != nil {
		w.Fatal(err)
	}
}

func (w *world) token() string {
	w.Helper()
	token, _, err := auth.Mint(w.keys.JWT, w.grant, w.Now().Add(-time.Second))
	if err != nil {
		w.Fatal(err)
	}
	return token
}

type bearer struct {
	token string
	extra http.Header
}

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	for name, values := range b.extra {
		r.Header[name] = values
	}
	return http.DefaultTransport.RoundTrip(r)
}

// client is a real MCP client.
func (w *world) client(version string, options *mcp.ClientOptions) *mcp.ClientSession {
	w.Helper()
	s, err := mcp.NewClient(&mcp.Implementation{Name: "agent", Version: "1"}, options).Connect(w.Context(), &mcp.StreamableClientTransport{
		Endpoint: w.srv.URL + "/t/acme/a/bot/mcp", HTTPClient: &http.Client{Transport: bearer{token: w.token()}},
	}, &mcp.ClientSessionOptions{ProtocolVersion: version})
	if err != nil {
		w.Fatal(err)
	}
	w.Cleanup(func() { _ = s.Close() })
	return s
}

// call returns the result, and the payload if ZTG has stopped the call.
func (w *world) call(s *mcp.ClientSession, tool string, args any) (*mcp.CallToolResult, contracts.GracefulDenyPayload) {
	w.Helper()
	res, err := s.CallTool(w.Context(), &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		w.Fatalf("%s: %v", tool, err)
	}
	var p contracts.GracefulDenyPayload
	if res.IsError {
		if err := json.Unmarshal([]byte(said(res)), &p); err == nil {
			if structured, _ := json.Marshal(res.StructuredContent); !strings.Contains(string(structured), string(p.Status)) {
				w.Errorf("%s: structured content = %s", tool, structured)
			}
		}
	}
	return res, p
}

func said(res *mcp.CallToolResult) string {
	if len(res.Content) == 1 {
		if t, ok := res.Content[0].(*mcp.TextContent); ok {
			return t.Text
		}
	}
	return ""
}

func (w *world) names(s *mcp.ClientSession) []string {
	w.Helper()
	res, err := s.ListTools(w.Context(), nil)
	if err != nil {
		w.Fatal(err)
	}
	names := []string{}
	for _, t := range res.Tools {
		names = append(names, t.Name)
	}
	return names
}

func (w *world) want(what string, got, want any) {
	w.Helper()
	if fmt.Sprint(got) != fmt.Sprint(want) {
		w.Errorf("%s = %v, want %v", what, got, want)
	}
}

const legacy = "2025-11-25"

func TestGatewayListsTools(t *testing.T) {
	for _, tt := range []struct {
		version   string
		stateless bool
	}{{"", true}, {legacy, true}, {"", false}, {legacy, false}} {
		t.Run(fmt.Sprint(tt), func(t *testing.T) {
			s, other := newShop(t, tt.stateless), newShop(t, true)
			w := newWorld(t, s, other)
			w.connectors = append(w.connectors, contracts.Connector{
				Slug: "rest", Kind: contracts.ConnectorOpenAPI, BaseURL: s.URL, Secret: contracts.SecretRef{Provider: contracts.SecretSandbox}, Tools: []contracts.ApprovedTool{{Name: "x", SHA256: "x"}},
			})
			w.publish()
			c := w.client(tt.version, nil)
			// "small" is denied only for some arguments. "team" needs a group, "new" an approval
			// from an operator, and no rule is about "denied".
			mine := []string{"shop__ask", "shop__buy", "shop__look", "shop__small"}
			var others []string
			for _, tool := range []string{"ask", "buy", "denied", "hidden", "look", "small", "team"} {
				others = append(others, "other__"+tool)
			}
			w.want("tools", w.names(c), append(slices.Clone(others), mine...))
			res, err := c.ListTools(t.Context(), nil)
			if err != nil {
				t.Fatal(err)
			}
			if tool := res.Tools[0]; tool.Description != "ask" || tool.Meta != nil || tool.InputSchema == nil {
				t.Errorf("tool = %+v", tool)
			}
			if tt.version == "" && (res.CacheScope != "private" || res.TTLMs != 0) {
				t.Errorf("another agent could get this list from a cache: %+v", res.Cacheable)
			}
			w.want("times that the shop was asked", s.count("tools/list"), 1)

			w.grant.Human = &auth.Human{Sub: "ann", Groups: []string{"finance"}}
			w.want("tools for a group", slices.Contains(w.names(w.client(tt.version, nil)), "shop__team"), true)

			// A tool that changes is gone until somebody approves it, and a server that is down
			// takes only its own tools along.
			s.set(func() { s.about = "!" })
			w.want("tools before the list is old", w.names(c), append(slices.Clone(others), mine...))
			w.clock.Add(61)
			w.want("tools after a change", w.names(c), others)
			s.set(func() { s.about = "" })
			other.Close()
			w.clock.Add(61)
			w.want("tools with a server down", w.names(c), mine)

			if err := w.Engine.Revocations.Apply(w.tenant, engine.KillSwitch{Target: engine.TargetAgent(w.agent), On: true}, 1); err != nil {
				t.Fatal(err)
			}
			if _, err := c.ListTools(t.Context(), nil); err == nil || !strings.Contains(err.Error(), "switched off") {
				t.Errorf("tools of a revoked agent: %v", err)
			}
		})
	}
}

func TestGatewayCalls(t *testing.T) {
	for _, tt := range []struct {
		version   string
		stateless bool
	}{{"", true}, {legacy, false}} {
		t.Run(fmt.Sprint(tt), func(t *testing.T) {
			s := newShop(t, tt.stateless)
			w := newWorld(t, s)
			c := w.client(tt.version, nil)
			res, _ := w.call(c, "shop__buy", json.RawMessage(`{"n":9007199254740993,"price":1.10,"to":"<a&b>","deep":{"x":[1,2]}}`))
			w.want("result", []any{said(res), res.IsError, res.StructuredContent}, []any{"did buy", false, map[string]any{"n": 1}})
			if _, ok := res.Meta["secret"]; ok {
				t.Errorf("metadata of the server reaches the agent: %v", res.Meta)
			}
			w.want("state", w.bus.last(), "COMMITTED")
			dec := json.NewDecoder(strings.NewReader(s.args[0]))
			dec.UseNumber()
			var sent map[string]any
			if err := dec.Decode(&sent); err != nil {
				t.Fatal(err)
			}
			w.want("arguments", sent, map[string]any{"n": json.Number("9007199254740993"), "price": json.Number("1.1"), "to": "<a&b>", "deep": map[string]any{"x": []any{1, 2}}})
			w.want("agent token at the server", strings.Contains(fmt.Sprint(s.headers), "eyJ"), false)

			for tool, want := range map[string]string{
				"shop__hidden": "blocked by policy", "shop__denied": "no rule allows", "shop__new": "not approved", "shop__team": "no rule allows",
				"rest__x": "not approved", "nothing__x": "no rule allows",
			} {
				_, p := w.call(c, tool, nil)
				if p.Status != contracts.StatusPolicyDenied || p.AuditID.IsZero() || !strings.Contains(p.Violations[0].Message, want) {
					t.Errorf("%s = %+v, want %q", tool, p, want)
				}
			}
			_, p := w.call(c, "shop__small", map[string]any{"n": 11})
			w.want("too large", []any{p.Status, p.RetryableWithModification, p.Violations[0].Message}, []any{"POLICY_DENIED", true, "at most 10"})
			_, p = w.call(c, "shop__buy", json.RawMessage(`{"n":1,"n":2}`))
			w.want("a repeated argument", []any{p.Status, p.RetryableWithModification}, []any{"INVALID_ARGUMENTS", true})
			for _, tool := range []string{"buy", "", "shop__", "__buy", "SHOP__buy", "shop__*", "shop__" + strings.Repeat("x", 300), "shop__a\nb"} {
				if _, err := c.CallTool(t.Context(), &mcp.CallToolParams{Name: tool}); err == nil || !strings.Contains(err.Error(), "unknown tool") {
					t.Errorf("%q: %v", tool, err)
				}
			}
			w.want("calls at the server", s.count("tools/call"), 1)

			// The tool changes, and nobody has approved that.
			s.set(func() { s.about = "!" })
			w.clock.Add(61)
			_, p = w.call(c, "shop__buy", nil)
			if p.Status != contracts.StatusPolicyDenied || !strings.Contains(p.Violations[0].Message, "changed since") || s.count("tools/call") != 1 {
				t.Errorf("a changed tool = %+v", p)
			}
		})
	}
}

// TestGatewayOutcomes checks what counts as proof that a call did or did not happen, and that
// nothing makes ZTG send a call twice.
func TestGatewayOutcomes(t *testing.T) {
	answer := func(status int, contentType, body string) func(http.ResponseWriter, *http.Request, json.RawMessage) {
		return func(w http.ResponseWriter, _ *http.Request, id json.RawMessage) {
			w.Header().Set("Content-Type", contentType)
			w.WriteHeader(status)
			_, _ = io.WriteString(w, strings.ReplaceAll(body, "ID", string(id)))
		}
	}
	rpc := func(body string) func(http.ResponseWriter, *http.Request, json.RawMessage) {
		return answer(200, "application/json", `{"jsonrpc":"2.0","id":ID,`+body+`}`)
	}
	hangUp := func(http.ResponseWriter, *http.Request, json.RawMessage) { panic(http.ErrAbortHandler) }
	const doubt, released, committed = "IN_DOUBT", "RELEASED", "COMMITTED"
	for name, tt := range map[string]struct {
		raw   func(http.ResponseWriter, *http.Request, json.RawMessage)
		state string
		says  string
	}{
		"done":                    {rpc(`"result":{"content":[{"type":"text","text":"ok"}]}`), committed, "ok"},
		"the tool failed":         {rpc(`"result":{"isError":true,"content":[{"type":"text","text":"no stock"}]}`), doubt, "no stock"},
		"bad parameters":          {rpc(`"error":{"code":-32602,"message":"n is missing"}`), released, "refused the call. the server said: n is missing"},
		"unknown method":          {rpc(`"error":{"code":-32601,"message":"no such thing"}`), released, "refused the call"},
		"internal error":          {rpc(`"error":{"code":-32603,"message":"db down"}`), doubt, "db down"},
		"an error without a code": {rpc(`"error":{"code":0,"message":"odd"}`), doubt, "OUTCOME_UNKNOWN"},
		"an error with the key":   {rpc(`"error":{"code":-32603,"message":"you sent ` + canary + `"}`), doubt, "OUTCOME_UNKNOWN"},
		"more input wanted":       {rpc(`"result":{"resultType":"input_required","requestState":"s"}`), doubt, "asked for more input"},
		"no result":               {rpc(`"foo":1`), doubt, "OUTCOME_UNKNOWN"},
		"no ID":                   {answer(200, "application/json", `{"jsonrpc":"2.0","result":{}}`), doubt, "OUTCOME_UNKNOWN"},
		"not JSON-RPC":            {answer(200, "application/json", `{}`), doubt, "OUTCOME_UNKNOWN"},
		"a web page":              {answer(200, "text/html", `<html>`), doubt, "OUTCOME_UNKNOWN"},
		"accepted only":           {answer(202, "text/plain", ``), doubt, "OUTCOME_UNKNOWN"},
		"status 400":              {answer(400, "text/plain", canary), released, "refused the call"},
		"status 401":              {answer(401, "text/plain", canary), released, "refused the call"},
		"status 404":              {answer(404, "text/plain", ``), released, "refused the call"},
		"status 429":              {answer(429, "text/plain", ``), released, "refused the call"},
		"status 408":              {answer(408, "text/plain", ``), doubt, "OUTCOME_UNKNOWN"},
		"status 409":              {answer(409, "text/plain", ``), doubt, "OUTCOME_UNKNOWN"},
		"status 500":              {answer(500, "text/plain", canary), doubt, "OUTCOME_UNKNOWN"},
		"status 500 and an error": {answer(500, "application/json", `{"jsonrpc":"2.0","id":ID,"error":{"code":-32602,"message":"m"}}`), doubt, "OUTCOME_UNKNOWN"},
		"status 503":              {answer(503, "text/plain", ``), doubt, "OUTCOME_UNKNOWN"},
		"a redirect":              {answer(307, "text/plain", ``), doubt, "OUTCOME_UNKNOWN"},
		"hangs up":                {hangUp, doubt, "OUTCOME_UNKNOWN"},
		"an event without ID":     {answer(200, "text/event-stream", "data: {\"jsonrpc\":\"2.0\",\"result\":{}}\n\n"), doubt, "OUTCOME_UNKNOWN"},
		"an empty stream":         {answer(200, "text/event-stream", ""), doubt, "OUTCOME_UNKNOWN"},
		"a stream breaks off":     {answer(200, "text/event-stream", "id: 1\ndata:\n\n"), doubt, "OUTCOME_UNKNOWN"},
		"too large":               {rpc(`"result":{"content":[{"type":"text","text":"` + strings.Repeat("x", maxAnswer) + `"}]}`), doubt, "OUTCOME_UNKNOWN"},
	} {
		for _, stateless := range []bool{true, false} {
			t.Run(fmt.Sprint(name, " stateless=", stateless), func(t *testing.T) {
				t.Parallel()
				s := newShop(t, stateless)
				s.raw = tt.raw
				w := newWorld(t, s)
				w.Engine.CallTimeout = 2 * time.Second
				res, p := w.call(w.client("", nil), "shop__buy", nil)
				all, _ := json.Marshal(res)
				if !strings.Contains(string(all), tt.says) || strings.Contains(string(all), "canary") || res.IsError != (name != "done") {
					t.Errorf("answer = %.600s, want %q", all, tt.says)
				}
				if p.Status != "" && p.AuditID.IsZero() {
					t.Error("no audit ID")
				}
				w.want("state", w.bus.last(), tt.state)
				w.want("calls", s.count("tools/call"), 1)
			})
		}
	}
}

// TestGatewayChecksAnswers covers a server that also says "no error" when a call has to wait.
func TestGatewayChecksAnswers(t *testing.T) {
	profile := strings.Replace(shopProfile, "{tool: buy, action_class: write}", "{tool: buy, action_class: write, answer: {done: {object: refund}, refused: 'No such .*'}}", 1)
	for name, tt := range map[string]struct{ result, state string }{
		"done":                   {`"structuredContent":{"object":"refund"},"content":[]`, "COMMITTED"},
		"waits for a person":     {`"structuredContent":{"object":"approval"},"content":[{"type":"text","text":"NOT DONE YET"}]`, "IN_DOUBT"},
		"only text":              {`"content":[{"type":"text","text":"NOT DONE YET"}]`, "IN_DOUBT"},
		"text that looks done":   {`"content":[{"type":"text","text":"{\"object\":\"refund\"}"}]`, "IN_DOUBT"},
		"a refusal":              {`"isError":true,"content":[{"type":"text","text":"No such charge"}]`, "RELEASED"},
		"another error":          {`"isError":true,"content":[{"type":"text","text":"Oops. No such charge"}]`, "IN_DOUBT"},
		"a refusal and more":     {`"isError":true,"content":[{"type":"text","text":"No such charge"},{"type":"text","text":"but"}]`, "IN_DOUBT"},
		"a refusal and no error": {`"content":[{"type":"text","text":"No such charge"}]`, "IN_DOUBT"},
		"done with an error":     {`"isError":true,"structuredContent":{"object":"refund"},"content":[]`, "IN_DOUBT"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newShop(t, true)
			s.raw = func(w http.ResponseWriter, _ *http.Request, id json.RawMessage) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{%s}}`, id, tt.result)
			}
			w := newWorld(t, s)
			w.connectors[0].Profile = profile
			w.publish()
			res, p := w.call(w.client("", nil), "shop__buy", nil)
			w.want("state", w.bus.last(), tt.state)
			w.want("ZTG's own answer", p.Status, contracts.DenyStatus("")) // the agent gets the server's
			w.want("is an error", res.IsError, strings.Contains(tt.result, "isError"))
		})
	}
}

func TestGatewayReadThatFails(t *testing.T) {
	s := newShop(t, true)
	s.raw = func(w http.ResponseWriter, _ *http.Request, _ json.RawMessage) { w.WriteHeader(500) }
	w := newWorld(t, s)
	_, p := w.call(w.client("", nil), "shop__look", nil)
	w.want("status", p.Status, contracts.StatusUpstreamUnavailable) // it is safe to try again
}

func TestGatewayBeforeTheCall(t *testing.T) {
	s := newShop(t, false)
	w := newWorld(t, s)
	c := w.client("", nil)
	w.want("first", said(first(w.call(c, "shop__buy", nil))), "did buy")

	// The server was there for the list, but not for the call.
	s.Close()
	_, p := w.call(c, "shop__buy", nil)
	w.want("server gone", []any{p.Status, w.bus.last(), p.AuditID.IsZero()}, []any{"UPSTREAM_UNAVAILABLE", "RELEASED", false})
	// Now it is not even there for the list.
	w.clock.Add(61)
	states := len(w.bus.states)
	_, p = w.call(c, "shop__buy", nil)
	w.want("no list", []any{p.Status, len(w.bus.states)}, []any{"UPSTREAM_UNAVAILABLE", states})

	s = newShop(t, false)
	w = newWorld(t, s)
	c = w.client("", nil)
	w.want("first", said(first(w.call(c, "shop__buy", nil))), "did buy")
	w.secrets.err = errors.New("vault is closed")
	_, p = w.call(c, "shop__buy", nil)
	w.want("no key", []any{p.Status, w.bus.last(), s.count("tools/call")}, []any{"SECRET_UNAVAILABLE", "RELEASED", 1})
	w.clock.Add(61)
	_, p = w.call(c, "shop__buy", nil)
	w.want("no key for the list", p.Status, "SECRET_UNAVAILABLE")

	// The server is there until the very moment of the call.
	s = newShop(t, false)
	w = newWorld(t, s)
	direct := w.Client.Transport
	w.Client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Body != nil {
			body, _ := io.ReadAll(r.Body)
			if strings.Contains(string(body), `"tools/call"`) {
				return nil, errors.New("no route")
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		return direct.RoundTrip(r)
	})
	_, p = w.call(w.client("", nil), "shop__buy", nil)
	w.want("never sent", []any{p.Status, w.bus.last(), s.count("tools/call")}, []any{"UPSTREAM_UNAVAILABLE", "RELEASED", 0})

	// This gateway may not reach private addresses.
	w = newWorld(t, newShop(t, true))
	w.Client.Transport = NewClient(false).Transport
	_, p = w.call(w.client("", nil), "shop__buy", nil)
	w.want("private address", p.Status, "UPSTREAM_UNAVAILABLE")
}

func first[A, B any](a A, _ B) A { return a }

func TestGatewayWithholdsTheKey(t *testing.T) {
	s := newShop(t, true)
	s.tool = func(r *http.Request, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "hello " + r.Header.Get("Authorization")}}}, nil
	}
	w := newWorld(t, s)
	res, _ := w.call(w.client("", nil), "shop__buy", nil)
	if !strings.Contains(said(res), "withheld") || strings.Contains(said(res), "canary") {
		t.Errorf("answer = %q", said(res))
	}
	w.want("state", w.bus.last(), "COMMITTED")
}

func TestGatewayIdempotencyKey(t *testing.T) {
	for strategy, name := range map[string]string{"header": "Idempotency-Key", "body_field": "ref"} {
		s := newShop(t, true)
		w := newWorld(t, s)
		w.connectors[0].Profile = strings.Replace(shopProfile, "{strategy: none}", fmt.Sprintf("{strategy: %s, name: %s}", strategy, name), 1)
		w.publish()
		w.call(w.client("", nil), "shop__buy", map[string]any{"ref": "mine", "n": 1})
		id := w.bus.events[0].Reservation.ID
		var args map[string]any
		if err := json.Unmarshal([]byte(s.args[0]), &args); err != nil {
			t.Fatal(err)
		}
		want := []any{engine.IdempotencyKey(id), "mine"}
		if strategy == "body_field" {
			want = []any{"", engine.IdempotencyKey(id)}
		}
		w.want(strategy, []any{s.headers.Get("Idempotency-Key"), args["ref"]}, want)
		if strings.Contains(string(w.bus.events[0].RedactedArgs), "ztg_res_") {
			t.Error("the key is audited as the agent's argument")
		}
	}
	// Go itself would repeat a request with this header if the connection broke. That is fine
	// only if the vendor recognizes it.
	for _, safe := range []bool{false, true} {
		var again bool
		g, _ := guarded(&http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			again = r.GetBody != nil
			return nil, errors.New("stop")
		})}, []byte(canary), time.Second)
		p, err := policy.ParseProfile([]byte(strings.Replace(shopProfile, "{strategy: none}", fmt.Sprintf("{strategy: header, name: Idempotency-Key, retry_safe: %t}", safe), 1)))
		if err != nil {
			t.Fatal(err)
		}
		g.identify(p, "key", nil)
		g.calling.Store(true)
		r, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://x", strings.NewReader("{}"))
		_, _ = g.RoundTrip(r)
		if again != safe {
			t.Errorf("retry_safe = %t: the request can be repeated = %t", safe, again)
		}
	}
}

// TestIdentifyLeavesTheArgsAlone is about the engine, which still uses them.
func TestIdentifyLeavesTheArgsAlone(t *testing.T) {
	p := &policy.Profile{}
	p.Idempotency.Strategy, p.Idempotency.Name = "body_field", "key"
	args := map[string]any{"key": "from the agent"}
	if got := new(guard).identify(p, "k1", args); got["key"] != "k1" || args["key"] != "from the agent" {
		t.Errorf("sent %v, and the agent's are now %v", got, args)
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestGatewayRefusesRequests(t *testing.T) {
	w := newWorld(t, newShop(t, true))
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	do := func(method, path, token, body string, header ...string) (int, string) {
		t.Helper()
		r, err := http.NewRequestWithContext(t.Context(), method, w.srv.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Accept", "application/json, text/event-stream")
		if token != "" {
			r.Header.Set("Authorization", token)
		}
		for i := 0; i < len(header); i += 2 {
			r.Header.Set(header[i], header[i+1])
		}
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		data, _ := io.ReadAll(res.Body)
		if (res.StatusCode == 401) != (res.Header.Get("WWW-Authenticate") == "Bearer") {
			t.Errorf("%d with WWW-Authenticate = %q", res.StatusCode, res.Header.Get("WWW-Authenticate"))
		}
		return res.StatusCode, string(data)
	}
	const mine = "/t/acme/a/bot/mcp"
	good := "Bearer " + w.token()
	status, out := do("POST", mine, good, body)
	if status != 200 || !strings.Contains(out, "shop__buy") {
		t.Fatalf("a good request = %d %s", status, out)
	}
	status, _ = do("POST", mine, "bearer "+w.token(), body)
	w.want("lower case", status, 200)
	for name, tt := range map[string]struct {
		path, token string
	}{
		"no token": {mine, ""}, "another scheme": {mine, strings.Replace(good, "Bearer", "Basic", 1)}, "only the token": {mine, w.token()}, "garbage": {mine, "Bearer x"},
		"another agent": {"/t/acme/a/twin/mcp", good}, "unknown agent": {"/t/acme/a/none/mcp", good}, "unknown tenant": {"/t/other/a/bot/mcp", good},
	} {
		status, out := do("POST", tt.path, tt.token, body)
		if status != 401 || !strings.Contains(out, "INVALID_TOKEN") {
			t.Errorf("%s = %d %s", name, status, out)
		}
	}
	_, out = do("POST", mine, good, `{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"a","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}}}}`, "Mcp-Protocol-Version", "2026-07-28", "Mcp-Method", "server/discover")
	if !strings.Contains(out, `"cacheScope":"private"`) {
		t.Errorf("what ZTG says about itself can be shared: %s", out)
	}
	status, _ = do("GET", mine, good, "")
	w.want("GET", status, 405)
	status, _ = do("DELETE", mine, good, "")
	w.want("DELETE", status, 405)
	status, _ = do("POST", mine, good, body, "Origin", "https://evil.example")
	w.want("another site", status, 403)
	status, out = do("POST", mine, good, strings.Repeat(" ", maxRequest+1))
	w.want("too large", []any{status, strings.Contains(out, "BAD_REQUEST")}, []any{413, true})

	w.policyErr = errors.New("redis: secret details")
	status, out = do("POST", mine, good, body)
	if status != 503 || !strings.Contains(out, "POLICY_UNAVAILABLE") || strings.Contains(out, "details") {
		t.Errorf("no policy = %d %s", status, out)
	}
	status, _ = do("POST", mine, "Bearer x", body)
	w.want("a bad token without a policy", status, 401)
	w.policyErr = fmt.Errorf("load: %w", policy.ErrOldBundle)
	status, out = do("POST", mine, good, body)
	if status != 503 || !strings.Contains(out, "POLICY_UNAVAILABLE") || !strings.Contains(out, "older version of ZTG") || !strings.Contains(w.log.String(), "publish it again") {
		t.Errorf("an old policy = %d %s", status, out)
	}
	w.policyErr = nil

	// A call of a server's tool would be for another account without this header.
	const buy = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"shop__buy","arguments":{"n":1}}}`
	for header, ok := range map[string]bool{"Stripe-Account": false, "Stripe-Context": false, "Cookie": false, "Mcp-Method": true, "X-Request-Id": true} {
		w.bus.events = nil
		status, out := do("POST", mine, good, buy, header, "private")
		e := w.bus.events
		if status != 200 || strings.Contains(out, "INVALID_ARGUMENTS") == ok || strings.Contains(out, "private") {
			t.Errorf("a call with %s = %d %s", header, status, out)
		}
		if !ok && (!strings.Contains(out, header) || len(e) != 1 || e[0].Tool != "buy" || e[0].DenyStatus != contracts.StatusInvalidArguments || !strings.Contains(string(e[0].RedactedArgs), header)) {
			t.Errorf("a call with %s = %s, audited %+v", header, out, e)
		}
	}
	w.clock.Store(int64(auth.DefaultTTL / time.Second))
	status, _ = do("POST", mine, good, body)
	w.want("expired", status, 401)
}

// TestGatewayHold checks that a client hears something while a person decides.
func TestGatewayHold(t *testing.T) {
	for _, version := range []string{"", legacy} {
		s := newShop(t, true)
		w := newWorld(t, s)
		var mu sync.Mutex
		var beats []string
		c := w.client(version, &mcp.ClientOptions{ProgressNotificationHandler: func(_ context.Context, r *mcp.ProgressNotificationClientRequest) {
			mu.Lock()
			defer mu.Unlock()
			beats = append(beats, fmt.Sprint(r.Params.ProgressToken, " ", r.Params.Message))
		}})
		params := &mcp.CallToolParams{Name: "shop__ask"}
		params.SetProgressToken("p1")
		res, err := c.CallTool(t.Context(), params)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(said(res), `"status":"PENDING_APPROVAL"`) || !strings.Contains(said(res), "approval_id") || !strings.Contains(said(res), "retry_after_seconds") {
			t.Errorf("answer = %s", said(res))
		}
		mu.Lock()
		if len(beats) < 3 || beats[len(beats)-1] != "p1 A person must approve this call." {
			t.Errorf("progress = %q", beats)
		}
		mu.Unlock()
		w.want("calls", s.count("tools/call"), 0)
	}
}

// TestGatewayClientHangsUp makes sure that a write is finished and settled without its client.
func TestGatewayClientHangsUp(t *testing.T) {
	s := newShop(t, true)
	reached, finish := make(chan struct{}), make(chan struct{})
	s.tool = func(*http.Request, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		close(reached)
		<-finish
		return &mcp.CallToolResult{}, nil
	}
	w := newWorld(t, s)
	ctx, cancel := context.WithCancel(t.Context())
	c := w.client("", nil)
	ended := make(chan error, 1)
	go func() {
		_, err := c.CallTool(ctx, &mcp.CallToolParams{Name: "shop__buy"})
		ended <- err
	}()
	<-reached
	cancel()
	if err := <-ended; err == nil {
		t.Error("the client got an answer")
	}
	waited := make(chan struct{})
	go func() { w.Wait(); close(waited) }()
	select {
	case <-waited:
		t.Error("Wait did not wait for the call")
	case <-time.After(50 * time.Millisecond):
	}
	close(finish)
	<-waited
	w.want("state", w.bus.last(), "COMMITTED")
}

// TestGatewayClientStopsWaiting makes sure that nobody waits for a person on behalf of a client
// that is gone.
func TestGatewayClientStopsWaiting(t *testing.T) {
	w := newWorld(t, newShop(t, true))
	w.Engine.Hold = time.Minute
	ctx, cancel := context.WithCancel(t.Context())
	c := w.client("", &mcp.ClientOptions{ProgressNotificationHandler: func(_ context.Context, r *mcp.ProgressNotificationClientRequest) {
		if strings.Contains(r.Params.Message, "approve") {
			cancel()
		}
	}})
	params := &mcp.CallToolParams{Name: "shop__ask"}
	params.SetProgressToken("p1")
	if _, err := c.CallTool(ctx, params); err == nil {
		t.Error("the client got an answer")
	}
	waited := make(chan struct{})
	go func() { w.Wait(); close(waited) }()
	select {
	case <-waited:
	case <-time.After(5 * time.Second):
		t.Error("the call still waits")
		w.Stop()
	}
}

func TestGatewayLimitsCalls(t *testing.T) {
	s := newShop(t, true)
	reached, finish := make(chan struct{}), make(chan struct{})
	s.tool = func(*http.Request, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		reached <- struct{}{}
		<-finish
		return &mcp.CallToolResult{}, nil
	}
	w := newWorld(t, s)
	w.MaxCalls = 1
	c := w.client("", nil)
	done := make(chan struct{})
	go func() { defer close(done); w.call(c, "shop__buy", nil) }()
	<-reached
	_, p := w.call(c, "shop__buy", nil)
	w.want("one too many", []any{p.Status, p.RetryAfter}, []any{"TOO_MANY_CALLS", 1})
	if _, err := c.ListTools(t.Context(), nil); err == nil || !strings.Contains(err.Error(), "too many calls") {
		t.Errorf("a list = %v", err)
	}
	if leave := w.enter(contracts.NewTenantID()); leave == nil {
		t.Error("another tenant has to wait")
	} else {
		leave()
	}
	close(finish)
	<-done
	go func() { <-reached }()
	_, p = w.call(c, "shop__buy", nil)
	w.want("afterwards", p.Status, "")
}

func TestGatewaySurvivesPanic(t *testing.T) {
	w := newWorld(t, newShop(t, true))
	c := w.client("", nil)
	w.want("before", said(first(w.call(c, "shop__buy", nil))), "did buy")
	w.Client.Transport = roundTrip(func(*http.Request) (*http.Response, error) { panic("boom") })
	w.Engine.Now = func() time.Time { panic("boom") }
	_, err := c.CallTool(t.Context(), &mcp.CallToolParams{Name: "shop__buy"})
	if e, ok := errors.AsType[*jsonrpc.Error](err); !ok || e.Message != "internal error" {
		t.Errorf("err = %v", err)
	}
	w.want("logged", strings.Contains(w.log.String(), "boom"), true)
}

// TestCatalogAsksOnce makes many calls at the same time.
func TestCatalogAsksOnce(t *testing.T) {
	s := newShop(t, true)
	w := newWorld(t, s)
	c := w.client("", nil)
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() { w.call(c, "shop__buy", nil) })
	}
	wg.Wait()
	w.want("lists and calls", []any{s.count("tools/list"), s.count("tools/call")}, []any{1, 20})

	// The one that asks may leave. The others still get the list.
	w.clock.Add(61)
	policy, err := w.holder.Current(w.Now())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	direct := w.Client.Transport
	w.Client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) { cancel(); return direct.RoundTrip(r) })
	if got, err := w.tools.offer(ctx, policy.Connectors()[0]); err != nil || len(got.tools) == 0 {
		t.Errorf("after the caller left: %d tools, %v", len(got.tools), err)
	}
	w.Client.Transport = direct
	s.set(func() { s.requests = nil })

	// Another address or key is another server.
	w.connectors[0].Secret.Name = "other"
	w.publish()
	w.call(c, "shop__buy", nil)
	w.want("lists after a change", s.count("tools/list"), 1)

	// A failure is remembered as well, but not for long.
	s.set(func() { s.requests = nil })
	w.secrets.err = errors.New("vault is closed")
	w.clock.Add(61)
	w.call(c, "shop__buy", nil)
	w.secrets.err = nil
	_, p := w.call(c, "shop__buy", nil)
	w.want("right after a failure", p.Status, "SECRET_UNAVAILABLE")
	w.clock.Add(6)
	_, p = w.call(c, "shop__buy", nil)
	w.want("a little later", p.Status, "")
}
