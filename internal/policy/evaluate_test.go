package policy

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/authreins/ztg/pkg/contracts"
)

var (
	testTenant = contracts.NewTenantID()
	testAgent  = contracts.NewAgentID()
	testNow    = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
)

// setup describes the policy of one agent; empty documents are left out.
type setup struct {
	guardrails, overrides string
	packs                 []string
	mode                  contracts.Mode
}

func (s setup) source(t *testing.T) Source {
	t.Helper()
	must := func(d *Document, err error) *Document {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	agent := AgentSource{ID: testAgent, Slug: "bot", CallerMode: contracts.CallerSharedBot, Mode: s.mode}
	for _, p := range s.packs {
		agent.Packs = append(agent.Packs, must(ParsePack([]byte(p))))
	}
	if s.overrides != "" {
		agent.Overrides = must(ParseOverrides([]byte("version: 1\n" + s.overrides)))
	}
	src := Source{TenantID: testTenant, TenantSlug: "acme", Version: 1, IssuedAt: testNow, Lease: time.Hour, Agents: []AgentSource{agent}}
	if s.guardrails != "" {
		src.Guardrails = must(ParseGuardrails([]byte("version: 1\n" + s.guardrails)))
	}
	return src
}

func (s setup) compile(t *testing.T) *Compiled {
	t.Helper()
	b, err := Build(s.source(t))
	if err != nil {
		t.Fatal(err)
	}
	c, err := Compile(b)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func pack(name, connector, body string) string {
	return "version: 1\nname: " + name + "\nconnector: " + connector + "\n" + body
}

const refundRules = `rules:
  - {id: small, category: access_surface, effect: ALLOW, tools: [refund], when: call.amount_cents <= 5000}
  - {id: medium, category: hitl_escalation, effect: REQUIRE_APPROVAL, tools: [refund], when: call.amount_cents > 5000 && call.amount_cents <= 50000}
  - {id: large, category: parameter_guard, effect: DENY, tools: [refund], when: call.amount_cents > 50000, reason: Refunds over $500 are not allowed.}
  - {id: hidden, category: access_surface, effect: DENY, tools: [api_write]}
  - {id: read, category: access_surface, effect: ALLOW, tools: [list, api_write]}
  - {id: finance, category: access_surface, effect: ALLOW, tools: [payout], groups: [finance]}
  - {id: note, category: parameter_guard, effect: ALLOW, tools: [note], when: 'args.text != ""'}
  - {id: optional, category: parameter_guard, effect: ALLOW, tools: [tag], when: '!has(args.tag) || args.tag == "ok"'}
`

func cents(c contracts.Cents) *contracts.Cents { return &c }

func call(tool string, amount *contracts.Cents) Call {
	return Call{Connector: "stripe", Tool: tool, Trigger: contracts.TriggerInteractive, Attributes: Attributes{AmountCents: amount, Currency: "USD"}}
}

func TestEvaluateEffects(t *testing.T) {
	c := setup{packs: []string{pack("stripe-safe", "stripe", refundRules)}}.compile(t)
	const deny, approve, allow = contracts.EffectDeny, contracts.EffectRequireApproval, contracts.EffectAllow
	tests := []struct {
		name      string
		call      Call
		want      contracts.Effect
		status    contracts.DenyStatus
		retryable bool
		violation contracts.Violation
	}{
		{"allowed", call("refund", cents(5000)), allow, "", false, contracts.Violation{}},
		{"approval needs no ALLOW", call("refund", cents(5001)), approve, "", false, contracts.Violation{}},
		{"denied by amount", call("refund", cents(50001)), deny, contracts.StatusPolicyDenied, true,
			contracts.Violation{RuleID: "stripe-safe/large", Message: "Refunds over $500 are not allowed."}},
		{"amount missing", call("refund", nil), deny, contracts.StatusRuleEvalError, true,
			contracts.Violation{RuleID: "stripe-safe/small", Field: "amount_cents", Message: `missing field "amount_cents"`}},
		{"argument missing", call("note", nil), deny, contracts.StatusRuleEvalError, true,
			contracts.Violation{RuleID: "stripe-safe/note", Field: "text", Message: `missing field "text"`}},
		{"optional argument missing", call("tag", nil), allow, "", false, contracts.Violation{}},
		{"unconditional deny beats allow", call("api_write", nil), deny, contracts.StatusPolicyDenied, false,
			contracts.Violation{RuleID: "stripe-safe/hidden", Message: "blocked by policy"}},
		{"no rule for the tool", call("unknown", nil), deny, contracts.StatusPolicyDenied, false,
			contracts.Violation{Message: "no rule allows this call"}},
		{"caller outside the group", call("payout", nil), deny, contracts.StatusPolicyDenied, false,
			contracts.Violation{Message: "no rule allows this call"}},
		{"same tool on another connector", Call{Connector: "other", Tool: "list", Trigger: contracts.TriggerInteractive}, deny,
			contracts.StatusPolicyDenied, false, contracts.Violation{Message: "no rule allows this call"}},
		{"unknown trigger", Call{Connector: "stripe", Tool: "list"}, deny, contracts.StatusPolicyDenied, false,
			contracts.Violation{Message: "unknown trigger"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := c.Evaluate(testAgent, tt.call)
			if d.Effect != tt.want || d.Status != tt.status || d.Retryable != tt.retryable {
				t.Fatalf("got %+v", d)
			}
			if tt.want == deny && !slices.Contains(d.Violations, tt.violation) {
				t.Errorf("violations = %+v, want %+v", d.Violations, tt.violation)
			}
		})
	}

	inGroup := call("payout", nil)
	inGroup.Groups = []string{"support", "finance"}
	if d := c.Evaluate(testAgent, inGroup); d.Effect != allow {
		t.Errorf("caller in the group: got %+v", d)
	}
	if d := c.Evaluate(contracts.NewAgentID(), call("list", nil)); d.Effect != deny || d.Status != contracts.StatusPolicyDenied {
		t.Errorf("unknown agent: got %+v", d)
	}
}

func TestEvalErrorsHideCELDetails(t *testing.T) {
	c := setup{packs: []string{pack("p", "stripe", `rules:
  - {id: typed, category: parameter_guard, effect: ALLOW, tools: [a], when: args.n > 5}
  - {id: costly, category: parameter_guard, effect: ALLOW, tools: [b], when: 'args.l.all(a, args.l.all(b, args.l.all(c, a + b + c > 0)))'}
  - {id: odd-key, category: parameter_guard, effect: ALLOW, tools: [c], when: 'args[args.k] == 1'}
`)}}.compile(t)
	big := make([]any, 200)
	for i := range big {
		big[i] = int64(1)
	}
	for tool, args := range map[string]map[string]any{"a": {"n": "text"}, "b": {"l": big}, "c": {"k": "secret-value"}} {
		cl := call(tool, nil)
		cl.Args = args
		d := c.Evaluate(testAgent, cl)
		if d.Effect != contracts.EffectDeny || d.Status != contracts.StatusRuleEvalError {
			t.Fatalf("%s: got %+v", tool, d)
		}
		if got := d.Violations[0].Message; got != "the rule could not be evaluated for these arguments" {
			t.Errorf("%s: message = %q", tool, got)
		}
	}
}

// Guardrails and overrides may tighten what packs grant, never add to it.
func TestApprovalOutsidePacksOnlyTightens(t *testing.T) {
	const approveAll = "rules:\n  - {id: ask, category: hitl_escalation, effect: REQUIRE_APPROVAL, tools: ['*']}\n"
	for name, s := range map[string]setup{
		"guardrail": {guardrails: approveAll, packs: []string{pack("p", "stripe", refundRules)}},
		"override":  {overrides: approveAll, packs: []string{pack("p", "stripe", refundRules)}},
	} {
		c := s.compile(t)
		if d := c.Evaluate(testAgent, call("list", nil)); d.Effect != contracts.EffectRequireApproval {
			t.Errorf("%s: a granted tool should need approval, got %+v", name, d)
		}
		if d := c.Evaluate(testAgent, call("unknown", nil)); d.Effect != contracts.EffectDeny {
			t.Errorf("%s: approval rule unlocked a tool no pack grants: %+v", name, d)
		}
		if c.Visible(testAgent, "stripe", "unknown", nil) {
			t.Errorf("%s: approval rule made an ungranted tool visible", name)
		}
	}
}

func TestStrictestPackWins(t *testing.T) {
	allow := pack("a", "stripe", "rules:\n  - {id: r, category: access_surface, effect: ALLOW, tools: [x]}\n")
	ask := pack("b", "stripe", "rules:\n  - {id: r, category: hitl_escalation, effect: REQUIRE_APPROVAL, tools: [x]}\n")
	deny := pack("c", "stripe", "rules:\n  - {id: r, category: access_surface, effect: DENY, tools: [x]}\n")
	for _, tt := range []struct {
		packs []string
		want  contracts.Effect
	}{
		{[]string{allow, ask}, contracts.EffectRequireApproval},
		{[]string{ask, allow}, contracts.EffectRequireApproval},
		{[]string{allow, ask, deny}, contracts.EffectDeny},
		{[]string{deny, allow}, contracts.EffectDeny},
	} {
		if d := (setup{packs: tt.packs}).compile(t).Evaluate(testAgent, call("x", nil)); d.Effect != tt.want {
			t.Errorf("got %+v, want effect %v", d, tt.want)
		}
	}
}

func TestQuotas(t *testing.T) {
	const allowAll = "rules:\n  - {id: r, category: access_surface, effect: ALLOW, tools: ['*']}\n"
	c := setup{
		guardrails: "quotas:\n  - {id: total, tools: ['*'], window: 24h, max_calls: 100}\n",
		packs:      []string{pack("p", "stripe", allowAll+"quotas:\n  - {id: money, tools: [refund], window: 24h, max_cents: 50000, currency: usd}\n")},
		overrides:  "quotas:\n  - {id: tighter, tools: [refund], window: 1h, max_cents: 1000, currency: USD}\n",
	}.compile(t)

	ids := func(d Decision) (out []string) {
		for _, q := range d.Quotas {
			out = append(out, q.ID)
		}
		return out
	}
	d := c.Evaluate(testAgent, call("refund", cents(10)))
	if d.Effect != contracts.EffectAllow || !slices.Equal(ids(d), []string{"org/total", "p/money", "agent/tighter"}) {
		t.Fatalf("got %+v with quotas %v", d, ids(d))
	}
	if d.Quotas[0].Scope != contracts.QuotaScopeOrg || d.Quotas[1].Scope != contracts.QuotaScopeAgent || d.Quotas[2].Scope != contracts.QuotaScopeAgent {
		t.Errorf("wrong scopes: %+v", d.Quotas)
	}
	if d := c.Evaluate(testAgent, call("list", nil)); !slices.Equal(ids(d), []string{"org/total"}) {
		t.Errorf("list draws on %v", ids(d))
	}

	euro := call("refund", cents(10))
	euro.Attributes.Currency = "EUR"
	noCurrency := call("refund", cents(10))
	noCurrency.Attributes.Currency = ""
	for name, tt := range map[string]struct {
		call   Call
		status contracts.DenyStatus
		field  string
	}{
		"other currency":   {euro, contracts.StatusPolicyDenied, "currency"},
		"missing currency": {noCurrency, contracts.StatusRuleEvalError, "currency"},
		"missing amount":   {call("refund", nil), contracts.StatusRuleEvalError, "amount_cents"},
		"negative amount":  {call("refund", cents(-1)), contracts.StatusPolicyDenied, "amount_cents"},
	} {
		d := c.Evaluate(testAgent, tt.call)
		if d.Effect != contracts.EffectDeny || d.Status != tt.status || d.Violations[0].Field != tt.field {
			t.Errorf("%s: got %+v", name, d)
		}
		if len(d.Quotas) != 0 {
			t.Errorf("%s: a denied call still draws on quotas", name)
		}
	}
}

func TestVisible(t *testing.T) {
	c := setup{
		guardrails: `rules:
  - {id: cron, category: context_taint, effect: DENY, tools: ['*'], when: trigger == "cron"}
  - {id: export, category: access_surface, effect: DENY, tools: [export]}
`,
		packs: []string{pack("p", "stripe", refundRules+"  - {id: exp, category: access_surface, effect: ALLOW, tools: [export]}\n")},
	}.compile(t)
	for _, tt := range []struct {
		connector, tool string
		groups          []string
		want            bool
	}{
		{"stripe", "list", nil, true},
		{"stripe", "refund", nil, true}, // only argument-dependent denies
		{"stripe", "api_write", nil, false},
		{"stripe", "export", nil, false},
		{"stripe", "unknown", nil, false},
		{"other", "list", nil, false},
		{"stripe", "payout", nil, false},
		{"stripe", "payout", []string{"finance"}, true},
	} {
		if got := c.Visible(testAgent, tt.connector, tt.tool, tt.groups); got != tt.want {
			t.Errorf("Visible(%s, %s, %v) = %v, want %v", tt.connector, tt.tool, tt.groups, got, tt.want)
		}
	}
	if c.Visible(contracts.NewAgentID(), "stripe", "list", nil) {
		t.Error("tool visible to an unknown agent")
	}
	cron := call("list", nil)
	cron.Trigger = contracts.TriggerCron
	if d := c.Evaluate(testAgent, cron); d.Effect != contracts.EffectDeny || d.Retryable {
		t.Errorf("cron call: got %+v, want a denial that changing arguments cannot fix", d)
	}
}

func TestTaint(t *testing.T) {
	c := setup{
		guardrails: "rules:\n  - {id: taint, category: context_taint, effect: DENY, tools: ['*'], when: tainted && call.action_class == \"write\"}\n",
		packs:      []string{pack("p", "stripe", "rules:\n  - {id: r, category: access_surface, effect: ALLOW, tools: ['*']}\n")},
	}.compile(t)
	for _, tt := range []struct {
		tainted bool
		class   string
		want    contracts.Effect
	}{{true, "write", contracts.EffectDeny}, {true, "read", contracts.EffectAllow}, {false, "write", contracts.EffectAllow}, {true, "", contracts.EffectDeny}} {
		cl := call("x", nil)
		cl.Tainted, cl.Attributes.ActionClass = tt.tainted, tt.class
		if d := c.Evaluate(testAgent, cl); d.Effect != tt.want {
			t.Errorf("tainted=%v class=%q: got %+v", tt.tainted, tt.class, d)
		}
	}
}

func TestBuildRejects(t *testing.T) {
	when := func(expr string) setup {
		return setup{packs: []string{pack("p", "stripe", "rules:\n  - id: r\n    category: parameter_guard\n    effect: DENY\n    tools: [x]\n    when: '"+expr+"'\n")}}
	}
	for name, s := range map[string]setup{
		"syntax error":         when("args.x >"),
		"unknown variable":     when("arguments.x > 1"),
		"not a condition":      when("args.x"),
		"misspelled attribute": when("call.amuont_cents > 1"),
		"same pack twice":      {packs: []string{pack("p", "stripe", refundRules), pack("p", "stripe", refundRules)}},
	} {
		if _, err := Build(s.source(t)); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(name, "attribute") && !strings.Contains(err.Error(), "amuont_cents") {
			t.Errorf("%s: error does not name the attribute: %v", name, err)
		}
	}

	ok := setup{packs: []string{pack("p", "stripe", refundRules)}}
	for name, breakIt := range map[string]func(*Source){
		"no tenant":       func(s *Source) { s.TenantID = contracts.TenantID{} },
		"no tenant slug":  func(s *Source) { s.TenantSlug = "" },
		"no version":      func(s *Source) { s.Version = 0 },
		"no lease":        func(s *Source) { s.Lease = 0 },
		"no agent ID":     func(s *Source) { s.Agents[0].ID = contracts.AgentID{} },
		"no slug":         func(s *Source) { s.Agents[0].Slug = "" },
		"no caller mode":  func(s *Source) { s.Agents[0].CallerMode = 0 },
		"duplicate agent": func(s *Source) { a := s.Agents[0]; a.Slug = "b"; s.Agents = append(s.Agents, a) },
		"duplicate slug":  func(s *Source) { a := s.Agents[0]; a.ID = contracts.NewAgentID(); s.Agents = append(s.Agents, a) },
	} {
		src := ok.source(t)
		breakIt(&src)
		if _, err := Build(src); err == nil {
			t.Errorf("%s: accepted", name)
		} else if errors.Is(err, ErrOldBundle) != (name == "no tenant slug") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestParseArgs(t *testing.T) {
	got, err := ParseArgs([]byte(`{"n": 9007199254740993, "f": 1.5, "o": {"l": [1, "a", null, true]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if got["n"] != int64(9007199254740993) || got["f"] != 1.5 || got["o"].(map[string]any)["l"].([]any)[0] != int64(1) {
		t.Errorf("got %#v", got)
	}
	if _, err := ParseArgs([]byte(`{"a":{"b":1},"b":{"a":1},"l":[{"a":1},{"a":2,"A1":3}]}`)); err != nil {
		t.Errorf("the same name in different places: %v", err)
	}
	if got, err := ParseArgs(nil); err != nil || len(got) != 0 {
		t.Errorf("no arguments = %v, %v; want an empty map", got, err)
	}
	for _, bad := range []string{`{"a":1,"a":2}`, `{"o":{"a":1,"\u0061":2}}`, `[1]`, `null`, `{} {}`, `{"a":`, `{"n":9223372036854775808}`, `{"n":1e999}`,
		`{"to":1,"To":2}`, `{"o":{"amount":1,"Amount":9000}}`, `{"l":[{"a":{"b":1,"B":2}}]}`, `{"s":1,"\u017f":2}`, `{"k":1,"\u212a":2}`,
	} {
		if got, err := ParseArgs([]byte(bad)); err == nil {
			t.Errorf("ParseArgs(%s) = %v, want an error", bad, got)
		}
	}
}

func TestAgentInURL(t *testing.T) {
	c := setup{}.compile(t)
	if got := c.Agent("acme", "bot"); got != testAgent {
		t.Errorf("Agent = %s, want %s", got, testAgent)
	}
	for _, url := range [][2]string{{"other", "bot"}, {"", "bot"}, {"acme", ""}, {"acme", "none"}, {"ACME", "bot"}} {
		if got := c.Agent(url[0], url[1]); !got.IsZero() {
			t.Errorf("Agent(%q) = %s, want nobody", url, got)
		}
	}
}
