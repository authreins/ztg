package control

import (
	"fmt"
	"strings"
	"testing"
)

func TestSimulate(t *testing.T) {
	c := newConsole(idleGateway(t))
	c.connect("stripe-api", "stripe-api")
	c.ok("POST", "packs", body{"template": "stripe-safe"})
	agent := body{"name": "Finance", "caller_mode": "single_owner", "packs": []string{"stripe-safe"}}
	c.ok("PUT", "agents/a", agent)
	refund := func(args string) string {
		return fmt.Sprintf(`{"agent": "a", "connector": "stripe-api", "tool": "create_refund", "trigger": "cron", "args": %s}`, args)
	}
	ask := func(in string) body {
		t.Helper()
		status, out := c.call("viewer", "POST", "policy/simulate", rawJSON(in))
		if status != 200 {
			t.Fatalf("%s = %d %v", in, status, out)
		}
		return out
	}
	limits := []any{body{"id": "stripe-safe/daily-refunds", "scope": "agent", "window_seconds": 86400.0, "max_cents": 100000.0, "currency": "USD"}}

	out := ask(refund(`{"charge": "ch_1", "amount": 2000, "currency": "usd"}`))
	c.want("an allowed refund", out, body{"published": nil, "draft": body{
		"decision": "ALLOW", "mode": "ENFORCE", "retryable_with_modification": false, "violations": []any{}, "rule_ids": []any{"stripe-safe/refunds"}, "limits": limits,
		"reads": body{"known": true, "action_class": "write", "untrusted": false, "amount_cents": 2000.0, "currency": "USD"},
	}})
	for name, tt := range map[string]struct {
		in, decision, status, rule string
	}{
		"a large refund":     {refund(`{"amount": 6000, "currency": "usd"}`), "REQUIRE_APPROVAL", "", "stripe-safe/refund-approval"},
		"a tainted agent":    {strings.Replace(refund(`{"amount": 1, "currency": "usd"}`), `{`, `{"tainted": true, `, 1), "REQUIRE_APPROVAL", "", "stripe-safe/refund-tainted"},
		"a huge refund":      {refund(`{"amount": 50001, "currency": "usd"}`), "DENY", "POLICY_DENIED", "stripe-safe/refund-maximum"},
		"another currency":   {refund(`{"amount": 1, "currency": "eur"}`), "DENY", "POLICY_DENIED", "stripe-safe/refund-currency"},
		"an extra field":     {refund(`{"amount": 1, "currency": "usd", "reverse_transfer": true}`), "DENY", "POLICY_DENIED", "stripe-safe/refund-fields"},
		"no amount":          {refund(`{"currency": "usd"}`), "DENY", "POLICY_DENIED", "stripe-safe/refund-amount"},
		"an odd currency":    {refund(`{"amount": 1, "currency": ["usd"]}`), "DENY", "RULE_EVAL_ERROR", ""},
		"no arguments":       {`{"agent": "a", "connector": "stripe-api", "tool": "list_invoices", "trigger": "cron"}`, "ALLOW", "", "stripe-safe/invoice-reads"},
		"an unknown tool":    {`{"agent": "a", "connector": "stripe-api", "tool": "drop", "trigger": "cron", "args": {}}`, "DENY", "POLICY_DENIED", ""},
		"an unknown service": {`{"agent": "a", "connector": "other", "tool": "create_refund", "trigger": "cron", "args": {}}`, "DENY", "POLICY_DENIED", ""},
	} {
		out := ask(tt.in)
		status, _ := field(out, "draft", "deny_status").(string)
		rule, _ := field(out, "draft", "rule_ids", 0).(string)
		if field(out, "draft", "decision") != tt.decision || status != tt.status || rule != tt.rule {
			t.Errorf("%s = %v, want %s %s by %s", name, out["draft"], tt.decision, tt.status, tt.rule)
		}
		known := tt.in != "" && !strings.Contains(tt.in, `"drop"`) && !strings.Contains(tt.in, `"other"`)
		if field(out, "draft", "reads", "known") != known || field(out, "draft", "reads", "untrusted") != !known {
			t.Errorf("%s: reads = %v", name, field(out, "draft", "reads"))
		}
	}

	c.want("the reason", field(ask(refund(`{"amount": 50001, "currency": "usd"}`)), "draft", "violations"),
		[]any{body{"rule_id": "stripe-safe/refund-maximum", "message": "refunds above 500 USD are blocked"}})

	// The two policies are told apart.
	c.publishDraft()
	source := c.ok("GET", "packs/stripe-safe", nil)["source_yaml"].(string)
	c.ok("PUT", "packs/stripe-safe", body{"source_yaml": strings.Replace(source, "max_cents: 100000", "max_cents: 1999", 1)})
	in := refund(`{"amount": 2000, "currency": "usd"}`)
	out = ask(in)
	c.want("published", field(out, "published", "decision"), "ALLOW")
	c.want("a refund above the whole limit", out["draft"], body{
		"decision": "DENY", "mode": "ENFORCE", "deny_status": "QUOTA_EXCEEDED", "retryable_with_modification": false, "rule_ids": []any{"stripe-safe/daily-refunds"},
		"violations": []any{body{"rule_id": "stripe-safe/daily-refunds", "message": "this limit has no room for the call, even when nothing else has used it"}},
		"limits":     []any{body{"id": "stripe-safe/daily-refunds", "scope": "agent", "window_seconds": 86400.0, "max_cents": 1999.0, "currency": "USD"}},
		"reads":      body{"known": true, "action_class": "write", "untrusted": false, "amount_cents": 2000.0, "currency": "USD"},
	})
	c.want("a refund that just fits", field(ask(refund(`{"amount": 1999, "currency": "usd"}`)), "draft", "decision"), "ALLOW")
	c.ok("PUT", "packs/stripe-safe", body{"source_yaml": strings.Replace(source, "max_cents: 100000\n    currency: USD", "max_calls: 0", 1)})
	c.want("a limit of no calls", field(ask(in), "draft", "deny_status"), "QUOTA_EXCEEDED")
	c.ok("PUT", "packs/stripe-safe", body{"source_yaml": strings.Replace(source, "max_cents: 100000\n    currency: USD", "max_calls: 1", 1)})
	c.want("a limit of one call", field(ask(in), "draft", "decision"), "ALLOW")
	agent["mode"] = "SHADOW"
	c.ok("PUT", "agents/a", agent)
	c.want("shadow mode", [2]any{field(ask(in), "published", "mode"), field(ask(in), "draft", "mode")}, [2]any{"ENFORCE", "SHADOW"})

	// A quarantined tool is blocked whatever the rules say, even in shadow mode.
	c.ok("POST", "connectors/stripe-api/tools", body{"quarantine": []string{"create_refund"}})
	out = ask(in)
	c.want("quarantined in the draft only", [3]any{field(out, "published", "decision"), field(out, "draft", "decision"), field(out, "draft", "mode")}, [3]any{"ALLOW", "DENY", "ENFORCE"})
	c.want("the reason", [2]any{field(out, "draft", "deny_status"), field(out, "draft", "violations", 0, "message")}, [2]any{"POLICY_DENIED", "the tool is not approved for this connector"})

	// Each policy reads the call with the profile that it holds.
	c.ok("PUT", "profiles/mine", body{"source_yaml": "version: 1\nname: mine\nkind: openapi\nidempotency: {strategy: none}\noperations:\n  - {tool: create_refund, method: POST, path: /v1/refunds, action_class: write}"})
	c.ok("PUT", "connectors/stripe-api", body{"base_url": "https://stripe-api.example", "profile": "mine", "secret": body{"provider": "mock_sandbox"}})
	out = ask(in)
	c.want("amounts", [2]any{field(out, "published", "reads", "amount_cents"), field(out, "draft", "reads", "amount_cents")}, [2]any{2000.0, nil})

	// A policy that cannot be read says so.
	if _, err := c.admin.Exec(t.Context(), "UPDATE policy_packs SET source_yaml = 'x'"); err != nil {
		t.Fatal(err)
	}
	if out = ask(in); out["draft"] != nil || out["problem"] == nil || field(out, "published", "decision") != "ALLOW" {
		t.Errorf("with a broken draft = %v", out)
	}
}

// rawJSON is sent as it is.
type rawJSON string

func (r rawJSON) MarshalJSON() ([]byte, error) { return []byte(r), nil }

func TestSimulateChecksItsInput(t *testing.T) {
	c := newConsole(idleGateway(t))
	c.ok("PUT", "profiles/shop", body{"source_yaml": shopProfile})
	c.connect("shop", "shop")
	c.ok("POST", "packs", body{"source_yaml": payPack + "  - {id: ops, tools: [buy], groups: [ops], window: 1h, max_calls: 0}\n"})
	c.ok("POST", "agents", body{"slug": "bot", "name": "bot", "caller_mode": "shared_bot", "packs": []string{"p"}})
	good := body{"agent": "bot", "connector": "shop", "tool": "buy", "trigger": "interactive"}
	with := func(name string, v any) body {
		in := body{}
		for k, old := range good {
			in[k] = old
		}
		in[name] = v
		return in
	}
	simulate := func(in body) any { return field(c.ok("POST", "policy/simulate", in), "draft", "decision") }
	c.want("nobody's groups", simulate(good), "ALLOW")
	c.want("another group", simulate(with("groups", []string{"dev"})), "ALLOW")
	c.want("a group with a limit", simulate(with("groups", []string{"dev", "ops"})), "DENY")

	for name, in := range map[string]body{
		"no agent": with("agent", ""), "a bad agent": with("agent", "a\x00"), "no connector": with("connector", ""), "a bad connector": with("connector", "a b"),
		"no tool": with("tool", " "), "a long tool": with("tool", strings.Repeat("x", maxTool+1)), "no trigger": {"agent": "bot", "connector": "shop", "tool": "buy"},
		"a list": with("args", []int{1}), "null": with("args", nil), "a huge number": with("args", body{"n": rawJSON("99999999999999999999")}),
		"groups without a shared bot": {"agent": "a", "connector": "shop", "tool": "buy", "trigger": "cron", "groups": []string{"ops"}},
	} {
		if message := c.refused("viewer", "POST", "policy/simulate", in, 422, "INVALID"); message == "" {
			t.Errorf("%s: no message", name)
		}
	}
	c.refused("viewer", "POST", "policy/simulate", with("agent", "nobody"), 404, "NOT_FOUND")
	c.refused("viewer", "POST", "policy/simulate", with("trigger", "x"), 400, "BAD_REQUEST")
	c.refused("viewer", "POST", "policy/simulate", rawJSON(`{"agent": "bot", "connector": "shop", "tool": "buy", "trigger": "cron", "args": {"a": 1, "a": 2}}`), 400, "BAD_REQUEST")

	// It leaves no trace, because nothing has happened.
	c.want("traces", c.query("SELECT ((SELECT count(*) FROM audit_logs) + (SELECT count(*) FROM outbox_events))::text"), "0")
	if strings.Contains(c.logs.String(), "policy/simulate") {
		t.Error("simulating is logged as a change")
	}
}
