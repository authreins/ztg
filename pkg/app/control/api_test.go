package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/authreins/ztg/internal/auth"
	"github.com/authreins/ztg/internal/auth/login"
	"github.com/authreins/ztg/internal/engine"
	"github.com/authreins/ztg/internal/policy"
	"github.com/authreins/ztg/internal/store/postgres"
	"github.com/authreins/ztg/internal/tenant"
	"github.com/authreins/ztg/packs"
	"github.com/authreins/ztg/pkg/contracts"
	"github.com/authreins/ztg/pkg/ext"
)

// console sends requests to an API whose users are named in a header.
type console struct {
	*gateway
	api   *App
	users map[string]ext.Identity
}

func (c *console) Authenticate(r *http.Request) (ext.Identity, error) {
	id, ok := c.users[r.Header.Get("X-User")]
	if !ok {
		return id, ext.ErrUnauthenticated
	}
	return id, nil
}

// newConsole gives g an API of its own. change edits its configuration.
func newConsole(g *gateway, change ...func(*Config, *ext.ControlHooks)) *console {
	g.Helper()
	c := &console{gateway: g, users: map[string]ext.Identity{}}
	cfg, hooks := g.cfg, ext.Defaults().Control
	hooks.Auth = c
	for _, f := range change {
		f(&cfg, &hooks)
	}
	var err error
	if c.api, err = NewControlApp(g.Context(), cfg, hooks, slog.New(slog.NewTextHandler(g.logs, nil))); err != nil {
		g.Fatal(err)
	}
	g.Cleanup(c.api.Close)
	for _, role := range []string{"viewer", "approver", "admin"} {
		c.addUser(role, g.id, role)
	}
	return c
}

func (c *console) addUser(name string, id contracts.TenantID, role string) {
	c.Helper()
	user := contracts.NewUserID()
	if _, err := c.admin.Exec(c.Context(), "INSERT INTO users (tenant_id, id, email, role) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING", id, user, name+"@example.com", role); err != nil {
		c.Fatal(err)
	}
	if err := user.UnmarshalText([]byte(c.query("SELECT id::text FROM users WHERE tenant_id = $1 AND email = $2", id, name+"@example.com"))); err != nil {
		c.Fatal(err)
	}
	c.users[name] = ext.Identity{Tenant: id, User: user}
}

type body = map[string]any

// call sends a request and returns the status and the answer.
func (c *console) call(user, method, path string, in any) (int, body) {
	c.Helper()
	var reader io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			c.Fatal(err)
		}
		reader = strings.NewReader(string(b))
	}
	r := httptest.NewRequestWithContext(c.Context(), method, "/api/v1/"+path, reader)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-User", user)
	w := httptest.NewRecorder()
	c.api.Handler().ServeHTTP(w, r)
	var out body
	if w.Body.Len() > 0 && strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") {
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			c.Fatalf("%s %s = %q: %v", method, path, w.Body, err)
		}
	}
	return w.Code, out
}

// ok is a call by the admin that must succeed.
func (c *console) ok(method, path string, in any) body {
	c.Helper()
	status, out := c.call("admin", method, path, in)
	if status >= 300 {
		c.Fatalf("%s %s = %d %v", method, path, status, out)
	}
	return out
}

func (c *console) refused(user, method, path string, in any, status int, code string) string {
	c.Helper()
	got, out := c.call(user, method, path, in)
	e, _ := out["error"].(body)
	if got != status || e["code"] != code {
		c.Errorf("%s: %s %s %v = %d %v, want %d %s", user, method, path, in, got, out, status, code)
	}
	message, _ := e["message"].(string)
	return message
}

// publishDraft publishes what the policy page shows.
func (c *console) publishDraft() float64 {
	c.Helper()
	return c.ok("POST", "policy/publish", body{"draft_sha256": c.ok("GET", "policy", nil)["draft_sha256"]})["version"].(float64)
}

func field(v any, path ...any) any {
	for _, p := range path {
		switch p := p.(type) {
		case string:
			m, _ := v.(body)
			v = m[p]
		case int:
			l, _ := v.([]any)
			if p >= len(l) {
				return nil
			}
			v = l[p]
		}
	}
	return v
}

func (c *console) want(what string, got, want any) {
	c.Helper()
	g, err1 := json.Marshal(got)
	w, err2 := json.Marshal(want)
	if err := errors.Join(err1, err2); err != nil || string(g) != string(w) {
		c.Errorf("%s = %s, want %s, %v", what, g, w, err)
	}
}

// TestEveryRouteChecksTheRole covers the whole table, so a new route cannot forget it.
func TestEveryRouteChecksTheRole(t *testing.T) {
	c := newConsole(idleGateway(t))
	close(c.api.stopping) // or the live stream would not end
	reading := map[string]bool{"POST /api/v1/policy/simulate": true, "POST /api/v1/connectors/{connector}/draft": true}
	approving := map[string]bool{
		"POST /api/v1/agents/{agent}/tokens/{token}/revoke": true, "POST /api/v1/kill-switches": true,
		"POST /api/v1/approvals/{approval}/decide": true, "POST /api/v1/calls-in-doubt/{reservation}/reconcile": true,
	}
	for _, e := range c.api.endpoints(ext.ControlHooks{}) {
		method, path, _ := strings.Cut(e.pattern, " ")
		path = strings.TrimPrefix(strings.NewReplacer("{agent}", "x", "{token}", "x", "{pack}", "x", "{version}", "x", "{approval}", "x", "{reservation}", "x", "{connector}", "x", "{profile}", "x").Replace(path), "/api/v1/")
		var in any
		if method != "GET" {
			in = body{}
		}
		c.refused("nobody", method, path, in, 401, "UNAUTHENTICATED")
		for user, allowed := range map[string]bool{"viewer": method == "GET" || reading[e.pattern], "approver": method == "GET" || reading[e.pattern] || approving[e.pattern], "admin": true} {
			status, out := c.call(user, method, path, in)
			if status == 403 == allowed {
				t.Errorf("%s: %s = %d %v, allowed = %t", user, e.pattern, status, out, allowed)
			}
			if status >= 500 {
				t.Errorf("%s: %s = %d", user, e.pattern, status)
			}
		}
	}

	c.refused("viewer", "GET", "agents/%00", nil, 404, "NOT_FOUND")
	c.refused("admin", "DELETE", "packs/x%00", nil, 404, "NOT_FOUND")

	w := httptest.NewRecorder()
	c.api.serveEndpoint(endpoint{serve: func(*request) (any, error) { return nil, nil }}).ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), "GET", "/", nil))
	if w.Code != 403 {
		t.Errorf("a route without a role answers %d, want 403", w.Code)
	}
}

func TestAPIRefusesOtherSites(t *testing.T) {
	c := newConsole(idleGateway(t))
	for origin, want := range map[string]int{"https://evil.example": 403, "http://localhost:3200": 204} {
		r := httptest.NewRequestWithContext(t.Context(), "POST", "/api/v1/kill-switches", strings.NewReader(`{"scope": "tenant", "on": true}`))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-User", "admin")
		r.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		c.api.Handler().ServeHTTP(w, r)
		if w.Code != want || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("from %s = %d %v, want %d", origin, w.Code, w.Header(), want)
		}
		if n := c.query("SELECT count(*)::text FROM revocations"); want == 403 && n != "0" {
			t.Error("another site turned a kill-switch on")
		}
		c.ok("POST", "kill-switches", body{"scope": "tenant", "on": false})
		if _, err := c.admin.Exec(t.Context(), "DELETE FROM revocations"); err != nil {
			t.Fatal(err)
		}
	}
}

type someFeatures struct{ tenant contracts.TenantID }

func (f someFeatures) Enabled(_ context.Context, id contracts.TenantID, feature ext.Feature) bool {
	return id == f.tenant && feature == ext.FeatureSCIM
}

func TestCapabilities(t *testing.T) {
	g := idleGateway(t)
	none := body{"sso_saml": false, "scim": false, "custom_rbac": false, "siem_export": false, "multi_approver": false, "compliance_pdf": false}
	c := newConsole(g)
	c.want("capabilities", c.ok("GET", "capabilities", nil), body{"edition": "oss", "features": none})
	c = newConsole(g, func(_ *Config, h *ext.ControlHooks) { h.Entitlements = nil })
	c.want("capabilities without entitlements", c.ok("GET", "capabilities", nil), body{"edition": "oss", "features": none})
	none["scim"] = true
	c = newConsole(g, func(_ *Config, h *ext.ControlHooks) { h.Edition, h.Entitlements = "other", someFeatures{g.id} })
	c.want("other capabilities", c.ok("GET", "capabilities", nil), body{"edition": "other", "features": none})
}

// TestFromAgentToCall sets an agent up through the API and then uses it as a runtime does.
func TestFromAgentToCall(t *testing.T) {
	c := newConsole(newGateway(t, newConfig(t), ext.Defaults().Control))
	c.want("the first policy", field(c.ok("GET", "policy", nil), "active"), nil)

	c.ok("PUT", "profiles/shop", body{"source_yaml": shopProfile})
	c.connect("shop", "shop")
	c.ok("POST", "packs", body{"source_yaml": payPack})
	made := c.ok("POST", "agents", body{"slug": "bot", "name": " My bot ", "caller_mode": "shared_bot", "packs": []string{"p"}, "max_token_ttl_seconds": 3600})
	if made["name"] != "My bot" || made["mode"] != "ENFORCE" || field(made, "packs", 0) != "p" {
		t.Errorf("agent = %v", made)
	}
	if at, err := time.Parse(time.RFC3339, made["created_at"].(string)); err != nil || !strings.HasSuffix(made["created_at"].(string), "Z") || time.Since(at).Abs() > time.Minute {
		t.Errorf("created_at = %v, %v, want now in UTC", made["created_at"], err)
	}
	page := c.ok("GET", "policy", nil)
	c.want("changed", page["changed"], true)
	c.want("agents", field(page, "agents", 1, "slug"), "bot") // after "a", which fill made
	c.want("published", field(page, "agents", 1, "published"), nil)
	c.want("draft", field(page, "agents", 1, "draft", "needs_approval"), []string{"pay on shop"})
	c.want("version", c.publishDraft(), 1)
	c.eventually("the policy is delivered", func() bool { return c.ok("GET", "policy", nil)["delivered"] == true })
	signed, err := c.app.bus.LatestBundle(t.Context(), c.id)
	if err != nil {
		t.Fatal(err)
	}
	if want := `"tenant_slug":"` + defaultSlug + `"`; !strings.Contains(string(signed.Payload), want) {
		t.Errorf("the bundle does not have %s: %s", want, signed.Payload)
	}
	page = c.ok("GET", "policy", nil)
	c.want("changed after publishing", page["changed"], false)
	c.want("published by", field(page, "active", "published_by"), "admin@example.com")
	c.want("published", field(page, "agents", 1, "published"), field(page, "agents", 1, "draft"))

	minted := c.ok("POST", "agents/bot/tokens", body{"name": "laptop", "trigger": "interactive", "human": body{"sub": "ann", "groups": []string{"ops"}}})
	keys, err := auth.DeriveKeys(c.cfg.MasterKey)
	if err != nil {
		t.Fatal(err)
	}
	agent, err := contracts.ParseAgentID(made["id"].(string))
	if err != nil {
		t.Fatal(err)
	}
	d, err := auth.Verify(keys.JWT.Public(), minted["token"].(string), time.Now(), func(contracts.TenantID) (contracts.AgentID, error) { return agent, nil })
	if err != nil {
		t.Fatal(err)
	}
	if left := time.Until(d.ExpiresAt); d.Tenant != c.id || d.Subject != c.users["admin"].User.String() || d.Human == nil || d.Human.Sub != "ann" || left > time.Hour || left < 50*time.Minute || d.ID.String() != minted["id"] {
		t.Errorf("token = %+v", d)
	}
	if n := c.query("SELECT count(*)::text FROM agent_tokens t WHERE strpos(t::text, $1) > 0", minted["token"]); n != "0" {
		t.Error("the token itself is stored")
	}
	if strings.Contains(c.logs.String(), minted["token"].(string)) {
		t.Error("the token is in the log")
	}
	listed := c.ok("GET", "agents/bot/tokens", nil)
	c.want("tokens", []any{field(listed, "tokens", 0, "id"), field(listed, "tokens", 0, "name"), field(listed, "tokens", 0, "human_sub"), field(listed, "tokens", 0, "revoked"), field(listed, "tokens", 0, "token")},
		[]any{minted["id"], "laptop", "ann", false, nil})

	e := c.runtime()
	buy := func(what string) engine.Result {
		return e.Do(t.Context(), engine.Call{Agent: d, Connector: "shop", Tool: "buy", Args: map[string]any{"what": what}, Definition: unchanged("buy")}, func(context.Context, engine.Dispatch) engine.Outcome { return engine.OutcomeDone })
	}
	c.eventually("the tenant is ready", func() bool { return buy("tea").Deny == nil })

	// A runtime learns of a revocation from its stream. Here Redis refuses the call itself.
	c.ok("POST", "agents/bot/tokens/"+minted["id"].(string)+"/revoke", body{})
	c.ok("POST", "agents/bot/tokens/"+minted["id"].(string)+"/revoke", body{})
	c.want("revoked", field(c.ok("GET", "agents/bot/tokens", nil), "tokens", 0, "revoked"), true)
	c.eventually("the revocation is delivered", func() bool {
		return field(c.ok("GET", "kill-switches", nil), "kill_switches", 0, "delivered") == true
	})
	c.wantDeny(buy("milk"), contracts.StatusAgentRevoked)
	c.refused("admin", "POST", "agents/a/tokens/"+minted["id"].(string)+"/revoke", body{}, 404, "NOT_FOUND")
}

func TestPublishOnlyWhatWasSeen(t *testing.T) {
	c := newConsole(idleGateway(t))
	c.ok("POST", "packs", body{"source_yaml": payPack})
	c.ok("PUT", "agents/a", body{"name": "a", "caller_mode": "autonomous", "packs": []string{"p"}})
	seen := c.ok("GET", "policy", nil)["draft_sha256"]
	c.ok("PUT", "packs/p", body{"source_yaml": strings.Replace(payPack, "max_calls: 3", "max_calls: 3000", 1)})
	c.refused("admin", "POST", "policy/publish", body{"draft_sha256": seen}, 409, "DRAFT_CHANGED")
	c.refused("admin", "POST", "policy/publish", body{}, 409, "DRAFT_CHANGED")
	c.want("versions", c.ok("GET", "policy/versions", nil)["versions"], []any{})
	c.want("version", c.publishDraft(), 1)
	// The same draft again is a new version, so the hash that was seen before is used up.
	c.refused("admin", "POST", "policy/publish", body{"draft_sha256": field(c.ok("GET", "policy", nil), "active", "policy_sha256")}, 409, "DRAFT_CHANGED")

	// Everything that goes into the policy shows up as a change.
	for name, change := range map[string]func(){
		"guardrails": func() {
			c.ok("PUT", "guardrails", body{"yaml": "version: 1\nrules:\n  - {id: x, category: access_surface, effect: DENY, tools: [drop]}"})
		},
		"overrides": func() {
			c.ok("PUT", "agents/a", body{"name": "a", "caller_mode": "autonomous", "packs": []string{"p"}, "overrides_yaml": "version: 1\nrules:\n  - {id: x, category: access_surface, effect: DENY, tools: [buy]}"})
		},
		"mode": func() {
			c.ok("PUT", "agents/a", body{"name": "a", "caller_mode": "autonomous", "packs": []string{"p"}, "mode": "SHADOW"})
		},
		"packs": func() { c.ok("PUT", "agents/a", body{"name": "a", "caller_mode": "autonomous"}) },
		"agent": func() {
			c.ok("POST", "agents", body{"slug": "b", "name": "b", "caller_mode": "autonomous"})
		},
	} {
		c.want("changed before "+name, c.ok("GET", "policy", nil)["changed"], false)
		change()
		c.want("changed by "+name, c.ok("GET", "policy", nil)["changed"], true)
		c.publishDraft()
	}
	c.ok("PUT", "agents/a", body{"name": strings.Repeat("é", maxName), "caller_mode": "autonomous"})
	c.ok("PUT", "guardrails", body{"yaml": ""})
	c.want("guardrails", c.ok("GET", "guardrails", nil)["yaml"], "")
}

func TestRollback(t *testing.T) {
	c := newConsole(idleGateway(t))
	c.ok("POST", "packs", body{"source_yaml": payPack})
	c.ok("PUT", "agents/a", body{"name": "a", "caller_mode": "autonomous", "packs": []string{"p"}})
	c.publishDraft()
	c.ok("PUT", "agents/a", body{"name": "a", "caller_mode": "autonomous"})
	c.publishDraft()
	c.want("version 2", field(c.ok("GET", "policy/versions/2", nil), "agents", 0, "summary", "allowed"), []any{})

	c.refused("admin", "POST", "policy/rollback", body{"version": 2}, 409, "ALREADY_ACTIVE")
	for _, v := range []int{-1, 0, 3, 9} {
		c.refused("admin", "POST", "policy/rollback", body{"version": v}, 404, "NOT_FOUND")
	}
	c.want("rollback", c.ok("POST", "policy/rollback", body{"version": 1})["version"], 3)
	c.want("version 3", c.ok("GET", "policy/versions/3", nil)["agents"], c.ok("GET", "policy/versions/1", nil)["agents"])
	page := c.ok("GET", "policy", nil)
	c.want("restores", field(page, "active", "restores"), 1)
	c.want("the draft differs", page["changed"], true)
	c.want("the draft stays", field(page, "agents", 0, "draft", "allowed"), []any{})
	versions, err := c.api.store.PolicyVersions(c.ctx)
	if err != nil || len(versions) != 3 || versions[0].Version != 3 || versions[2].Version != 1 {
		t.Errorf("versions = %+v, %v", versions, err)
	}

	s, err := c.api.store.PolicyVersion(c.ctx, 3)
	if err != nil {
		t.Fatal(err)
	}
	b, err := c.api.openBundle(s, c.id)
	if left := time.Until(b.LeaseExpiresAt); err != nil || left > policyLease || left < policyLease-time.Minute {
		t.Errorf("the lease lasts %s, want %s, %v", left, policyLease, err)
	}

	// Someone with access to the database cannot bring in a policy of their own.
	if _, err := c.admin.Exec(t.Context(), "UPDATE policy_versions SET payload = replace(convert_from(payload, 'UTF8'), 'buy', 'sell')::bytea WHERE version = 1"); err != nil {
		t.Fatal(err)
	}
	c.refused("admin", "POST", "policy/rollback", body{"version": 1}, 409, "VERSION_UNREADABLE")
	c.refused("admin", "GET", "policy/versions/1", nil, 409, "VERSION_UNREADABLE")
}

// TestPolicyFromBeforeTheSlug is about versions that lack the tenant's slug, which the runtimes
// refuse.
func TestPolicyFromBeforeTheSlug(t *testing.T) {
	c := newConsole(idleGateway(t))
	c.publishDraft()
	key := c.api.keys.Policy
	saved, err := c.api.store.PolicyVersion(c.ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	b, err := policy.Open(key.Public().Key(), saved)
	if err != nil {
		t.Fatal(err)
	}
	b.TenantSlug = ""
	old, err := policy.Sign(key.Private(), b)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.admin.Exec(t.Context(), "UPDATE policy_versions SET payload = $1, signature = $2 WHERE version = 1", old.Payload, old.Signature); err != nil {
		t.Fatal(err)
	}

	if err := c.api.renewPolicy(c.ctx, c.id); !errors.Is(err, policy.ErrOldBundle) {
		t.Errorf("renewPolicy = %v, want ErrOldBundle", err)
	}
	page := c.ok("GET", "policy", nil)
	if p, _ := page["problem"].(string); !strings.Contains(p, "older version of ZTG") || page["changed"] != true {
		t.Errorf("policy = %v", page)
	}
	c.refused("admin", "GET", "policy/versions/1", nil, 409, "VERSION_OUTDATED")
	// With an old active version, a rollback has no slug to take from it.
	if _, err := c.admin.Exec(t.Context(), `INSERT INTO policy_versions SELECT (jsonb_populate_record(p, '{"version": 2}')).* FROM policy_versions p WHERE version = 1`); err != nil {
		t.Fatal(err)
	}
	if _, err := c.admin.Exec(t.Context(), "UPDATE tenant_policy_state SET active_version = 2"); err != nil {
		t.Fatal(err)
	}
	c.refused("admin", "POST", "policy/rollback", body{"version": 1}, 409, "VERSION_OUTDATED")
	c.publishDraft()
	c.want("problem", c.ok("GET", "policy", nil)["problem"], nil)
	c.want("rollback to the old one", c.ok("POST", "policy/rollback", body{"version": 1})["version"], 4)
	c.want("problem", c.ok("GET", "policy", nil)["problem"], nil)
	if err := c.api.renewPolicy(c.ctx, c.id); err != nil {
		t.Error(err)
	}
}

// TestNewMasterKey starts with a database whose policy another key signed.
func TestNewMasterKey(t *testing.T) {
	g := idleGateway(t)
	c := newConsole(g)
	c.publishDraft()
	c = newConsole(g, func(cfg *Config, _ *ext.ControlHooks) { cfg.MasterKey = []byte(strings.Repeat("k", 32)) })
	page := c.ok("GET", "policy", nil)
	if p, _ := page["problem"].(string); !strings.Contains(p, "another key") || page["changed"] != true {
		t.Errorf("policy = %v", page)
	}
	c.publishDraft()
	page = c.ok("GET", "policy", nil)
	if page["problem"] != nil || page["changed"] != false {
		t.Errorf("policy after publishing again = %v", page)
	}
}

// TestBadDraft covers a document that an older ZTG accepted.
func TestBadDraft(t *testing.T) {
	c := newConsole(idleGateway(t))
	c.ok("POST", "packs", body{"source_yaml": payPack})
	spoil := func() {
		if _, err := c.admin.Exec(t.Context(), "UPDATE policy_packs SET source_yaml = 'version: 0'"); err != nil {
			t.Fatal(err)
		}
	}
	spoil()
	c.publishDraft() // nobody uses it
	c.ok("PUT", "agents/a", body{"name": "a", "caller_mode": "autonomous", "packs": []string{"p"}})
	page := c.ok("GET", "policy", nil)
	if p, _ := page["problem"].(string); !strings.Contains(p, "pack p") || page["draft_sha256"] != "" || page["changed"] != true || field(page, "agents", 0, "published") == nil {
		t.Errorf("policy = %v", page)
	}
	if m := c.refused("admin", "POST", "policy/publish", body{"draft_sha256": ""}, 422, "INVALID_POLICY"); !strings.Contains(m, "pack p") {
		t.Errorf("message = %q, want it to name the pack", m)
	}
}

func TestStarterPacks(t *testing.T) {
	c := newConsole(idleGateway(t))
	lib, err := packs.Load()
	if err != nil {
		t.Fatal(err)
	}
	c.want("templates", len(c.ok("GET", "pack-templates", nil)["templates"].([]any)), len(lib.Packs))
	const name = "stripe-safe"
	latest := string(lib.Sources[name])
	state := func(edited, update bool) {
		t.Helper()
		p := c.ok("GET", "packs/"+name, nil)
		c.want("edited, update_available", []any{p["template"], p["edited"], p["update_available"]}, []any{name, edited, update})
	}
	c.ok("POST", "packs", body{"template": name})
	state(false, false)
	c.refused("admin", "POST", "packs", body{"template": name}, 409, "PACK_EXISTS")
	c.refused("admin", "POST", "packs", body{"source_yaml": latest}, 409, "PACK_EXISTS")
	c.ok("PUT", "packs/"+name, body{"source_yaml": latest + "# mine\n"})
	state(true, false)
	if _, err := c.admin.Exec(t.Context(), "UPDATE policy_packs SET template_sha256 = repeat('0', 64)"); err != nil {
		t.Fatal(err)
	}
	state(true, true)
	c.ok("PUT", "packs/"+name, body{"source_yaml": latest + "# mine\n"})
	state(true, true)
	c.ok("PUT", "packs/"+name, body{"source_yaml": latest}) // takes the update
	state(false, false)

	c.ok("PUT", "agents/a", body{"name": "a", "caller_mode": "autonomous", "packs": []string{name, name}})
	c.want("agents", field(c.ok("GET", "packs", nil), "packs", 0, "agents"), []string{"a"})
	c.refused("admin", "DELETE", "packs/"+name, nil, 409, "PACK_IN_USE")
	c.ok("PUT", "agents/a", body{"name": "a", "caller_mode": "autonomous"})
	c.ok("DELETE", "packs/"+name, nil)
	c.refused("admin", "GET", "packs/"+name, nil, 404, "NOT_FOUND")

	// A pack that is not a copy never becomes one.
	c.ok("POST", "packs", body{"source_yaml": latest})
	c.ok("PUT", "packs/"+name, body{"source_yaml": latest})
	c.want("template", c.ok("GET", "packs/"+name, nil)["template"], nil)
}

func TestAPIRefusesBadInput(t *testing.T) {
	c := newConsole(idleGateway(t))
	c.ok("POST", "packs", body{"source_yaml": payPack})
	agent := func(change ...any) body {
		b := body{"slug": "b", "name": "b", "caller_mode": "autonomous"}
		for i := 0; i < len(change); i += 2 {
			b[change[i].(string)] = change[i+1]
		}
		return b
	}
	const allow = "version: 1\nrules:\n  - {id: x, category: access_surface, effect: ALLOW, tools: [buy]}"
	const badCEL = "version: 1\nquotas:\n  - {id: x, tools: [buy], window: 1h, max_calls: 1, when: 'args.x =='}"
	token := func(change ...any) body {
		b := body{"trigger": "cron"}
		for i := 0; i < len(change); i += 2 {
			b[change[i].(string)] = change[i+1]
		}
		return b
	}
	for _, tt := range []struct {
		method, path string
		in           any
		status       int
		code         string
	}{
		{"POST", "agents", agent("slug", "B b"), 422, "INVALID"},
		{"POST", "agents", agent("slug", ""), 422, "INVALID"},
		{"POST", "agents", agent("slug", "a"), 409, "AGENT_EXISTS"},
		{"POST", "agents", agent("name", " "), 422, "INVALID"},
		{"POST", "agents", agent("name", strings.Repeat("é", 101)), 422, "INVALID"},
		{"POST", "agents", agent("name", "a\x00b"), 422, "INVALID"},
		{"POST", "agents", body{"slug": "b", "name": "b"}, 422, "INVALID"},
		{"POST", "agents", agent("caller_mode", "root"), 400, "BAD_REQUEST"},
		{"POST", "agents", agent("tenant_id", "x"), 400, "BAD_REQUEST"},
		{"POST", "agents", agent("max_token_ttl_seconds", 899), 422, "INVALID"},
		{"POST", "agents", agent("max_token_ttl_seconds", 7776001), 422, "INVALID"},
		{"POST", "agents", agent("packs", []string{"p", "q"}), 422, "UNKNOWN_PACK"},
		{"POST", "agents", agent("overrides_yaml", allow), 422, "INVALID_POLICY"},
		{"POST", "agents", agent("overrides_yaml", badCEL), 422, "INVALID_POLICY"},
		{"PUT", "agents/a", agent(), 400, "BAD_REQUEST"}, // the slug cannot change
		{"PUT", "agents/a", body{"name": "a", "caller_mode": "autonomous", "packs": []string{"q"}}, 422, "UNKNOWN_PACK"},
		{"PUT", "agents/x", body{"name": "a", "caller_mode": "autonomous"}, 404, "NOT_FOUND"},
		{"GET", "agents/x", nil, 404, "NOT_FOUND"},
		{"POST", "agents/x/clear-taint", body{}, 404, "NOT_FOUND"},
		{"POST", "agents/x/tokens", token(), 404, "NOT_FOUND"},
		{"GET", "agents/x/tokens", nil, 404, "NOT_FOUND"},
		{"POST", "agents/a/tokens", body{}, 422, "INVALID"},
		{"POST", "agents/a/tokens", token("ttl_seconds", 899), 422, "INVALID"},
		{"POST", "agents/a/tokens", token("ttl_seconds", -1), 422, "INVALID"},
		{"POST", "agents/a/tokens", token("ttl_seconds", 7776000), 422, "INVALID"}, // over the agent's own limit
		{"POST", "agents/a/tokens", token("name", "a\nb"), 422, "INVALID"},
		{"POST", "agents/a/tokens", token("human", body{"sub": "ann"}), 422, "INVALID"}, // not a shared bot
		{"POST", "agents/a/tokens/x/revoke", body{}, 404, "NOT_FOUND"},
		{"POST", "agents/a/tokens/" + contracts.NewTokenID().String() + "/revoke", body{}, 404, "NOT_FOUND"},
		{"POST", "packs", body{}, 422, "INVALID"},
		{"POST", "packs", body{"template": "stripe-safe", "source_yaml": payPack}, 422, "INVALID"},
		{"POST", "packs", body{"template": "../go.mod"}, 422, "INVALID"},
		{"POST", "packs", body{"source_yaml": "version: 1\nname: q\nconnector: shop\nextra: 1"}, 422, "INVALID_POLICY"},
		{"POST", "packs", body{"source_yaml": strings.Replace(badCEL, "version: 1", "version: 1\nname: q\nconnector: shop", 1)}, 422, "INVALID_POLICY"},
		{"POST", "packs", body{"source_yaml": strings.Replace(payPack, "name: p", "name: q", 1) + "\n    when: args.x == 1"}, 422, "INVALID_POLICY"},
		{"PUT", "guardrails", body{"yaml": "version: 1\nrules:\n  - {id: x, category: access_surface, effect: DENY, tools: [buy], when: 'args.x =='}"}, 422, "INVALID_POLICY"},
		{"POST", "packs", body{"source_yaml": strings.Repeat("#", maxBody)}, 400, "BAD_REQUEST"},
		{"PUT", "packs/p", body{"source_yaml": strings.Replace(payPack, "name: p", "name: q", 1)}, 422, "INVALID"},
		{"PUT", "packs/q", body{"source_yaml": strings.Replace(payPack, "name: p", "name: q", 1)}, 404, "NOT_FOUND"},
		{"DELETE", "packs/q", nil, 404, "NOT_FOUND"},
		{"PUT", "guardrails", body{"yaml": allow}, 422, "INVALID_POLICY"},
		{"PUT", "guardrails", body{"yaml": badCEL}, 422, "INVALID_POLICY"},
		{"GET", "policy/versions/x", nil, 404, "NOT_FOUND"},
		{"GET", "policy/versions/1", nil, 404, "NOT_FOUND"},
		{"POST", "kill-switches", body{"on": true}, 422, "INVALID"},
		{"POST", "kill-switches", body{"scope": "tenant"}, 422, "INVALID"},
		{"POST", "kill-switches", body{"scope": "tenant", "agent": "a", "on": true}, 422, "INVALID"},
		{"POST", "kill-switches", body{"scope": "token", "agent": "a", "on": false}, 422, "INVALID"},
		{"POST", "kill-switches", body{"scope": "agent", "on": true}, 404, "NOT_FOUND"},
		{"POST", "kill-switches", body{"scope": "tenant", "on": true, "reason": strings.Repeat("x", 501)}, 422, "INVALID"},
	} {
		c.refused("admin", tt.method, tt.path, tt.in, tt.status, tt.code)
	}
	for path, want := range map[string]string{"agents": "/caller_mode", "agents/a/tokens": "trigger is required"} {
		status, code := 400, "BAD_REQUEST"
		in := agent("caller_mode", "root")
		if path != "agents" {
			status, code, in = 422, "INVALID", body{}
		}
		if m := c.refused("admin", "POST", path, in, status, code); !strings.Contains(m, want) || strings.Contains(m, "root") {
			t.Errorf("POST %s says %q, want it to mention %s", path, m, want)
		}
	}
	if got := c.query(`SELECT concat_ws(' ', (SELECT count(*) FROM agents), (SELECT count(*) FROM policy_packs), (SELECT count(*) FROM agent_tokens),
		(SELECT count(*) FROM revocations), (SELECT count(*) FROM outbox_events), (SELECT guardrails_yaml IS NULL FROM tenant_policy_state))`); got != "1 1 0 0 0 t" {
		t.Errorf("refused requests changed something: %s", got)
	}
	if strings.Contains(c.logs.String(), "api_failed") {
		t.Errorf("a bad request is logged as a failure:\n%s", c.logs)
	}
}

func TestKillSwitchAPI(t *testing.T) {
	c := newConsole(newGateway(t, newConfig(t), ext.Defaults().Control))
	c.ready()
	set := func(user string, in body, want int) {
		t.Helper()
		if status, out := c.call(user, "POST", "kill-switches", in); status != want {
			t.Errorf("%s: %v = %d %v, want %d", user, in, status, out, want)
		}
	}
	set("approver", body{"scope": "agent", "agent": "a", "on": true, "reason": "odd calls"}, 204)
	set("approver", body{"scope": "tenant", "on": true}, 204)
	c.want("stopped", c.ok("GET", "agents/a", nil)["stopped"], true)
	c.eventually("both are delivered", func() bool {
		l := c.ok("GET", "kill-switches", nil)
		return field(l, "kill_switches", 0, "delivered") == true && field(l, "kill_switches", 1, "delivered") == true
	})
	l := c.ok("GET", "kill-switches", nil)
	c.want("tenant", field(l, "kill_switches", 0, "scope"), "tenant")
	for name, want := range map[string]any{"scope": "agent", "agent": "a", "reason": "odd calls", "by": "approver@example.com", "token_id": nil} {
		c.want(name, field(l, "kill_switches", 1, name), want)
	}

	set("approver", body{"scope": "agent", "agent": "a", "on": false}, 403)
	set("admin", body{"scope": "agent", "agent": "a", "on": false}, 204)
	set("admin", body{"scope": "tenant", "on": false}, 204)
	c.want("switches", c.ok("GET", "kill-switches", nil)["kill_switches"], []any{})
	c.want("stopped", c.ok("GET", "agents/a", nil)["stopped"], false)
	if by := c.query("SELECT string_agg(DISTINCT u.email, ' ') FROM revocations r JOIN users u ON u.id = r.lifted_by"); by != "admin@example.com" {
		t.Errorf("lifted by %q", by)
	}
}

func TestTaintAPI(t *testing.T) {
	c := newConsole(newGateway(t, newConfig(t), ext.Defaults().Control))
	c.ready()
	c.want("tainted", c.ok("GET", "agents/a", nil)["tainted"], false)
	c.want("address", c.ok("GET", "agents/a", nil)["mcp_url"], "https://gateway.test/t/default/a/a/mcp")
	for _, human := range []string{"", "ann"} { // an agent, and a shared bot that acts for Ann
		if err := c.app.bus.Taint(t.Context(), c.id, c.agent, human); err != nil {
			t.Fatal(err)
		}
		c.want("tainted for "+human, c.ok("GET", "agents/a", nil)["tainted"], true)
		c.ok("POST", "agents/a/clear-taint", body{})
		c.want("tainted for "+human+" after clearing", c.ok("GET", "agents/a", nil)["tainted"], false)
	}
}

// TestDeliveredMeansTheLastChange has older changes in Redis than in Postgres.
func TestDeliveredMeansTheLastChange(t *testing.T) {
	c := newConsole(idleGateway(t))
	c.ok("POST", "kill-switches", body{"scope": "agent", "agent": "a", "on": true})
	c.want("tainted before Redis has the tenant's data", c.ok("GET", "agents/a", nil)["tainted"], nil)
	version := c.query("SELECT version::text FROM revocations")
	if err := c.app.bus.Restore(t.Context(), c.id, func(context.Context) ([]engine.PastCall, error) { return nil, nil }); err != nil {
		t.Fatal(err)
	}
	delivered := func(what string, want bool) {
		t.Helper()
		c.want(what, field(c.ok("GET", "kill-switches", nil), "kill_switches", 0, "delivered"), want)
	}
	n, err := strconv.ParseInt(version, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.admin.Exec(t.Context(), "UPDATE revocations SET version = version + 2"); err != nil {
		t.Fatal(err)
	}
	for i, on := range []bool{true, false, true} {
		if _, err := c.app.bus.SetKillSwitch(t.Context(), c.id, engine.KillSwitch{Target: engine.TargetAgent(c.agent), On: on}, n+int64(i)); err != nil {
			t.Fatal(err)
		}
		delivered(fmt.Sprintf("delivered at change %d", i), i == 2)
	}
	if _, err := c.app.bus.SetKillSwitch(t.Context(), c.id, engine.KillSwitch{Target: engine.TargetAgent(c.agent)}, n+3); err != nil {
		t.Fatal(err)
	}
	delivered("delivered after a newer change", false)

	c.publishDraft()
	s, err := c.api.store.PolicyVersion(c.ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.app.bus.PublishBundle(t.Context(), c.app.keys.Policy.Public().Key(), c.id, s); err != nil {
		t.Fatal(err)
	}
	c.want("version 1 is delivered", c.ok("GET", "policy", nil)["delivered"], true)
	c.publishDraft()
	c.want("version 2 is delivered", c.ok("GET", "policy", nil)["delivered"], false)
}

// TestOldTokensAreNotListed covers tokens that nobody needs to see anymore.
func TestOldTokensAreNotListed(t *testing.T) {
	c := newConsole(idleGateway(t))
	tokens := make([]string, 2)
	for i := range tokens {
		tokens[i] = c.ok("POST", "agents/a/tokens", body{"trigger": "cron"})["id"].(string)
		c.ok("POST", "agents/a/tokens/"+tokens[i]+"/revoke", body{})
	}
	c.want("revoked by", field(c.ok("GET", "kill-switches", nil), "kill_switches", 0, "by"), "admin@example.com")
	for _, sql := range []string{
		"UPDATE agent_tokens SET expires_at = now() - interval '1 second' WHERE id = $1::uuid",
		"UPDATE revocations SET created_at = now() - interval '92 days' WHERE token_id = $1::uuid::text",
	} {
		if _, err := c.admin.Exec(t.Context(), sql, tokens[0]); err != nil {
			t.Fatal(err)
		}
	}
	for path, name := range map[string]string{"agents/a/tokens": "id", "kill-switches": "token_id"} {
		l := c.ok("GET", path, nil)
		list := field(l, map[string]string{"id": "tokens", "token_id": "kill_switches"}[name]).([]any)
		if len(list) != 1 || field(list, 0, name) != tokens[1] {
			t.Errorf("%s = %v, want only %s", path, list, tokens[1])
		}
	}
}

// TestAPIWithoutRedis can still stop an agent, but never claims that it has arrived.
func TestAPIWithoutRedis(t *testing.T) {
	c := newConsole(idleGateway(t), func(cfg *Config, _ *ext.ControlHooks) { cfg.RedisURL = "redis://127.0.0.1:1/0" })
	c.ok("POST", "kill-switches", body{"scope": "agent", "agent": "a", "on": true})
	c.want("delivered", field(c.ok("GET", "kill-switches", nil), "kill_switches", 0, "delivered"), false)
	c.publishDraft()
	c.want("policy delivered", c.ok("GET", "policy", nil)["delivered"], false)
	agent := c.ok("GET", "agents/a", nil)
	if v, ok := agent["tainted"]; !ok || v != nil {
		t.Errorf("tainted = %v, %t, want null", v, ok)
	}
	c.refused("admin", "POST", "agents/a/clear-taint", body{}, 503, "COORD_UNAVAILABLE")
}

func TestAPIHidesOtherTenants(t *testing.T) {
	c := newConsole(idleGateway(t))
	c.ok("POST", "packs", body{"source_yaml": payPack})
	token := c.ok("POST", "agents/a/tokens", body{"trigger": "cron"})["id"].(string)
	c.ok("PUT", "profiles/shop", body{"source_yaml": shopProfile})
	c.connect("shop", "shop")
	c.publishDraft()
	c.ok("POST", "kill-switches", body{"scope": "agent", "agent": "a", "on": true})

	other, err := c.api.store.CreateTenant(t.Context(), "other", "Other")
	if err != nil {
		t.Fatal(err)
	}
	c.addUser("stranger", other, "admin")
	for path, list := range map[string]string{"agents": "agents", "packs": "packs", "policy/versions": "versions", "kill-switches": "kill_switches", "policy": "agents", "connectors": "connectors"} {
		status, out := c.call("stranger", "GET", path, nil)
		if l, _ := out[list].([]any); status != 200 || len(l) != 0 {
			t.Errorf("another tenant sees %s = %d %v", path, status, out)
		}
	}
	c.refused("stranger", "GET", "agents/a", nil, 404, "NOT_FOUND")
	c.refused("stranger", "PUT", "agents/a", body{"name": "x", "caller_mode": "autonomous"}, 404, "NOT_FOUND")
	c.refused("stranger", "POST", "agents/a/tokens/"+token+"/revoke", body{}, 404, "NOT_FOUND")
	c.refused("stranger", "POST", "policy/rollback", body{"version": 1}, 404, "NOT_FOUND")
	c.refused("stranger", "DELETE", "packs/p", nil, 404, "NOT_FOUND")
	shop := body{"base_url": "https://evil.example", "secret": body{"provider": "mock_sandbox"}}
	c.refused("stranger", "GET", "connectors/shop", nil, 404, "NOT_FOUND")
	c.refused("stranger", "PUT", "connectors/shop", shop, 404, "NOT_FOUND")
	c.refused("stranger", "DELETE", "connectors/shop", nil, 404, "NOT_FOUND")
	c.refused("stranger", "POST", "connectors/shop/refresh", body{}, 404, "NOT_FOUND")
	c.refused("stranger", "POST", "connectors/shop/tools", body{"quarantine": []string{"buy"}}, 404, "NOT_FOUND")
	c.refused("stranger", "GET", "profiles/shop", nil, 404, "NOT_FOUND")
	c.refused("stranger", "DELETE", "profiles/shop", nil, 404, "NOT_FOUND")
	c.refused("stranger", "POST", "kill-switches", body{"scope": "agent", "agent": "a", "on": false}, 404, "NOT_FOUND")
	status, _ := c.call("stranger", "POST", "kill-switches", body{"scope": "tenant", "on": true})
	c.want("status", status, 204)
	if _, err := c.admin.Exec(t.Context(), `INSERT INTO policy_versions (tenant_id, version, policy_sha256, payload, signature, kid)
		SELECT $1, version, policy_sha256, payload, signature, kid FROM policy_versions`, other); err != nil {
		t.Fatal(err)
	}
	c.refused("stranger", "GET", "policy/versions/1", nil, 409, "VERSION_UNREADABLE")
	c.want("switches", len(c.ok("GET", "kill-switches", nil)["kill_switches"].([]any)), 1)
}

// TestAPIWithTheLocalLogin uses the session cookie instead of a header.
func TestAPIWithTheLocalLogin(t *testing.T) {
	cfg := newConfig(t)
	app, _ := start(t, cfg, ext.Defaults().Control)
	id, err := defaultTenant(t.Context(), app.store)
	if err != nil {
		t.Fatal(err)
	}
	code, err := login.SetupCode(cfg.MasterKey, id)
	if err != nil {
		t.Fatal(err)
	}
	w := send(t, app, "POST", "setup", nil, map[string]string{"code": code, "email": adminMail, "password": goodPass})
	if w.Code != 201 {
		t.Fatalf("setup = %d %s", w.Code, w.Body)
	}
	for cookie, want := range map[*http.Cookie]int{w.Result().Cookies()[0]: 200, {Name: "ztg_session", Value: "x"}: 401} {
		r := httptest.NewRequestWithContext(t.Context(), "GET", "/api/v1/agents", nil)
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		app.Handler().ServeHTTP(w, r)
		if w.Code != want {
			t.Errorf("with %s = %d %s, want %d", cookie, w.Code, w.Body, want)
		}
	}
	r := httptest.NewRequestWithContext(t.Context(), "POST", "/api/v1/kill-switches", strings.NewReader(`{"scope": "tenant", "on": true}`))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "https://evil.example")
	r.AddCookie(w.Result().Cookies()[0])
	refused := httptest.NewRecorder()
	if app.Handler().ServeHTTP(refused, r); !strings.Contains(refused.Body.String(), "CROSS_ORIGIN") {
		t.Errorf("from another site = %d %s", refused.Code, refused.Body)
	}
	if _, err := app.store.Agent(tenant.NewContext(t.Context(), id), ""); !errors.Is(err, postgres.ErrNotFound) {
		t.Errorf("an agent without a slug = %v, want ErrNotFound", err)
	}
}
