package policy

import (
	"slices"
	"testing"

	"github.com/authreins/ztg/pkg/contracts"
)

func TestSummarize(t *testing.T) {
	s, ok := setup{
		mode: contracts.ModeShadow,
		guardrails: `rules:
  - {id: cron, category: context_taint, effect: DENY, tools: ['*'], when: trigger == "cron" && call.action_class != "read"}
  - {id: export, category: access_surface, effect: DENY, tools: [export]}
quotas:
  - {id: calls, tools: ['*'], window: 1h, max_calls: 100}
`,
		packs: []string{pack("p", "stripe", `rules:
  - {id: small, category: access_surface, effect: ALLOW, tools: [refund], when: call.amount_cents <= 5000}
  - {id: medium, category: hitl_escalation, effect: REQUIRE_APPROVAL, tools: [refund], when: 'call.amount_cents > 5000 && (call.currency in ["usd", "eur"] || !has(args.note))'}
  - {id: read, category: access_surface, effect: ALLOW, tools: [list, export, void]}
  - {id: odd, category: access_surface, effect: ALLOW, tools: [odd], when: args.name.startsWith("a")}
  - {id: outside, category: access_surface, effect: DENY, tools: [outside], when: '!(call.symbol in ["A", "B"])'}
  - {id: presence, category: access_surface, effect: ALLOW, tools: [presence], when: has(args.x) == false}
  - {id: pay, category: access_surface, effect: ALLOW, tools: [payout], groups: [finance, ops]}
quotas:
  - {id: money, tools: [refund], window: 24h, max_cents: 50000, currency: usd}
  - {id: yen, tools: [void], window: 90s, max_cents: 500, currency: jpy, max_calls: 1}
`)},
		overrides: "rules:\n  - {id: ask, category: hitl_escalation, effect: REQUIRE_APPROVAL, tools: [void, never_granted]}\n",
	}.compile(t).Summarize(testAgent)
	if !ok {
		t.Fatal("agent not found")
	}
	want := Summary{
		Mode: contracts.ModeShadow,
		Allowed: []string{
			`refund on stripe, if the amount is at most 5000 cents`,
			`list on stripe`,
			`odd on stripe, if this holds: args.name.startsWith("a")`,
			`presence on stripe, if this holds: has(args.x) == false`,
			`payout on stripe, for callers in finance or ops`,
		},
		NeedsApproval: []string{
			`refund on stripe, if the amount is more than 5000 cents and (the currency is one of "usd", "eur" or "note" is not given)`,
			`void on any connector`,
		},
		Blocked: []string{
			`every tool on any connector, if the trigger is "cron" and the action class is not "read"`,
			`export on any connector`,
			`outside on stripe, if the symbol is not one of "A", "B"`,
		},
		Limits: []string{
			`every tool on any connector: at most 100 calls every 1 hour, shared by all agents`,
			`refund on stripe: at most 500.00 USD every 24 hours`,
			`void on stripe: at most 1 call and 500 JPY every 90 seconds`,
		},
	}
	if s.Mode != want.Mode {
		t.Errorf("mode = %v", s.Mode)
	}
	for _, sec := range []struct {
		name      string
		got, want []string
	}{{"allowed", s.Allowed, want.Allowed}, {"needs approval", s.NeedsApproval, want.NeedsApproval}, {"blocked", s.Blocked, want.Blocked}, {"limits", s.Limits, want.Limits}} {
		if !slices.Equal(sec.got, sec.want) {
			t.Errorf("%s:\n got %q\nwant %q", sec.name, sec.got, sec.want)
		}
	}
	if _, ok := (setup{packs: []string{pack("p", "stripe", refundRules)}}).compile(t).Summarize(contracts.NewAgentID()); ok {
		t.Error("summary returned for an unknown agent")
	}
}
