package policy

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/authreins/ztg/pkg/contracts"
)

// Whatever the packs allow, adding guardrails or overrides must never loosen a
// decision, reveal a hidden tool or drop a quota.
func TestTighteningNeverWidens(t *testing.T) {
	for seed := range uint64(10) {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			checkTightening(t, rand.New(rand.NewPCG(seed, 0)))
		})
	}
}

func checkTightening(t *testing.T, r *rand.Rand) {
	pick := func(options ...string) string { return options[r.IntN(len(options))] }
	doc := func(effects ...string) string {
		var b strings.Builder
		b.WriteString("rules:\n")
		for i := range 1 + r.IntN(3) {
			fmt.Fprintf(&b, "  - {id: r%d, category: access_surface, effect: %s, tools: [%s]%s%s}\n", i,
				pick(effects...), pick("a", "b", "'*'"),
				pick("", ", groups: [g]"),
				pick("", ", when: call.amount_cents > 10", ", when: tainted", ", when: args.x == 1"))
		}
		if r.IntN(2) == 0 {
			fmt.Fprintf(&b, "quotas:\n  - {id: q, tools: [%s], window: 1h, max_calls: 5}\n", pick("a", "b", "'*'"))
		}
		return b.String()
	}
	for i := range 300 {
		base := setup{packs: []string{pack("p", "stripe", doc("ALLOW", "REQUIRE_APPROVAL", "DENY"))}}
		tight := base
		tight.guardrails, tight.overrides = doc("REQUIRE_APPROVAL", "DENY"), doc("REQUIRE_APPROVAL", "DENY")
		before, after := base.compile(t), tight.compile(t)
		for _, tool := range []string{"a", "b", "c"} {
			for _, groups := range [][]string{nil, {"g"}} {
				c := Call{Connector: "stripe", Tool: tool, Groups: groups, Trigger: contracts.TriggerCron, Tainted: r.IntN(2) == 0,
					Args: map[string]any{"x": int64(r.IntN(2))}, Attributes: Attributes{AmountCents: cents(contracts.Cents(r.IntN(20)))}}
				was, is := before.Evaluate(testAgent, c), after.Evaluate(testAgent, c)
				if is.Effect > was.Effect {
					t.Fatalf("policy %d widened %+v from %+v to %+v\n%+v", i, c, was, is, tight)
				}
				if is.Effect != contracts.EffectDeny && len(is.Quotas) < len(was.Quotas) {
					t.Fatalf("policy %d dropped a quota\n%+v", i, tight)
				}
				if after.Visible(testAgent, "stripe", tool, groups) && !before.Visible(testAgent, "stripe", tool, groups) {
					t.Fatalf("policy %d revealed %s\n%+v", i, tool, tight)
				}
			}
		}
	}
}
