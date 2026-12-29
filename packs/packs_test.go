package packs

import (
	"encoding/json"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/authreins/ztg/internal/policy"
	"github.com/authreins/ztg/pkg/contracts"
)

// connectors maps each connector name that the packs use to its profile.
var connectors = map[string]string{"stripe": "stripe", "stripe-api": "stripe-api", "alpaca": "alpaca", "twilio": "twilio"}

func load(t *testing.T) Library {
	t.Helper()
	lib, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	return lib
}

var agentID = contracts.NewAgentID()

func compile(t *testing.T, docs ...*policy.Document) *policy.Compiled {
	t.Helper()
	b, err := policy.Build(policy.Source{
		TenantID: contracts.NewTenantID(), TenantSlug: "acme", Version: 1, IssuedAt: time.Now(), Lease: time.Hour,
		Agents: []policy.AgentSource{{ID: agentID, Slug: "a", CallerMode: contracts.CallerAutonomous, Packs: docs}},
	})
	if err != nil {
		t.Fatal(err)
	}
	c, err := policy.Compile(b)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestLibrary(t *testing.T) {
	lib := load(t)
	if got, want := slices.Sorted(maps.Keys(lib.Packs)), []string{"alpaca-defensive", "stripe-safe", "twilio-anti-fraud"}; !slices.Equal(got, want) {
		t.Errorf("packs = %v, want %v", got, want)
	}
	// A misspelled tool in a DENY would silently block nothing.
	for name, pack := range lib.Packs {
		check := func(id string, m policy.MatchSpec) {
			profile := lib.Profiles[connectors[m.Connector]]
			if profile == nil {
				t.Errorf("%s/%s: no profile for connector %q", name, id, m.Connector)
				return
			}
			for _, tool := range m.Tools {
				if !slices.ContainsFunc(profile.Operations, func(op policy.Operation) bool { return op.Tool == tool }) {
					t.Errorf("%s/%s: %s has no tool %q", name, id, profile.Name, tool)
				}
			}
		}
		for _, r := range pack.Rules {
			check(r.ID, r.MatchSpec)
		}
		for _, q := range pack.Quotas {
			check(q.ID, q.MatchSpec)
		}
	}
	// Every write must be decided on purpose.
	c := compile(t, slices.Collect(maps.Values(lib.Packs))...)
	for connector, name := range connectors {
		for _, op := range lib.Profiles[name].Operations {
			if op.ActionClass != policy.ActionWrite {
				continue
			}
			mentioned := false
			for _, pack := range lib.Packs {
				for _, r := range pack.Rules {
					mentioned = mentioned || r.Connector == connector && slices.Contains(r.Tools, op.Tool)
				}
			}
			if !mentioned {
				t.Errorf("no pack rule mentions the write %s on %s", op.Tool, connector)
			}
		}
	}
	if _, ok := c.Summarize(agentID); !ok {
		t.Error("no summary")
	}
}

const (
	allow    = "ALLOW"
	approval = "REQUIRE_APPROVAL"
	deny     = "DENY"
)

func TestStarterPacks(t *testing.T) {
	lib := load(t)
	tests := []struct {
		name, connector, tool, args string
		tainted                     bool
		want                        string
		quotas                      int
	}{
		{"docs", "stripe", "stripe_api_details", `{}`, false, allow, 0},
		{"broad read", "stripe", "stripe_api_read", `{}`, false, approval, 0},
		{"broad write", "stripe", "stripe_api_write", `{}`, false, deny, 0},
		{"send money", "stripe", "send_money", `{}`, false, deny, 0},
		{"new Stripe tool", "stripe", "delete_everything", `{}`, false, deny, 0},
		{"invoice read", "stripe-api", "list_invoices", `{"limit":10}`, false, allow, 0},
		{"payout", "stripe-api", "create_payout", `{"amount":1,"currency":"usd"}`, false, deny, 0},
		{"payment link", "stripe-api", "create_payment_link", `{}`, false, deny, 0},
		{"refund tool on the wrong connector", "stripe", "create_refund", `{"amount":1,"currency":"usd"}`, false, deny, 0},
		{"small refund", "stripe-api", "create_refund", `{"charge":"ch_1","amount":"5000","currency":"usd"}`, false, allow, 1},
		{"medium refund", "stripe-api", "create_refund", `{"charge":"ch_1","amount":5001,"currency":"usd"}`, false, approval, 1},
		{"largest refund", "stripe-api", "create_refund", `{"charge":"ch_1","amount":50000,"currency":"usd"}`, false, approval, 1},
		{"refund too large", "stripe-api", "create_refund", `{"charge":"ch_1","amount":50001,"currency":"usd"}`, false, deny, 0},
		{"refund without an amount", "stripe-api", "create_refund", `{"charge":"ch_1","currency":"usd"}`, false, deny, 0},
		{"refund without a currency", "stripe-api", "create_refund", `{"charge":"ch_1","amount":100}`, false, deny, 0},
		{"refund in euros", "stripe-api", "create_refund", `{"charge":"ch_1","amount":100,"currency":"eur"}`, false, deny, 0},
		{"refund with an API version", "stripe-api", "create_refund", `{"Stripe-Version":"2026-06-24","charge":"ch_1","amount":100,"currency":"usd"}`, false, allow, 1},
		{"refund for another account", "stripe-api", "create_refund", `{"Stripe-Account":"acct_1","charge":"ch_1","amount":100,"currency":"usd"}`, false, deny, 0},
		{"refund sent elsewhere", "stripe-api", "create_refund", `{"charge":"ch_1","amount":100,"currency":"usd","instructions_email":"x@example.com"}`, false, deny, 0},
		{"small refund after untrusted content", "stripe-api", "create_refund", `{"charge":"ch_1","amount":100,"currency":"usd"}`, true, approval, 1},
		{"large refund after untrusted content", "stripe-api", "create_refund", `{"charge":"ch_1","amount":50001,"currency":"usd"}`, true, deny, 0},

		{"positions", "alpaca", "list_positions", `{}`, false, allow, 0},
		{"small buy", "alpaca", "create_order", `{"symbol":"AAPL","qty":"4","side":"buy","type":"limit","time_in_force":"day","limit_price":"250"}`, false, allow, 2},
		{"medium buy", "alpaca", "create_order", `{"symbol":"AAPL","qty":"4","side":"buy","type":"limit","time_in_force":"day","limit_price":"250.01"}`, false, approval, 2},
		{"buy too large", "alpaca", "create_order", `{"symbol":"AAPL","qty":"21","side":"buy","type":"limit","time_in_force":"day","limit_price":"250"}`, false, deny, 0},
		{"large buy after untrusted content", "alpaca", "create_order", `{"symbol":"AAPL","qty":"21","side":"buy","type":"limit","time_in_force":"day","limit_price":"250"}`, true, deny, 0},
		{"small buy after untrusted content", "alpaca", "create_order", `{"symbol":"AAPL","qty":"1","side":"buy","type":"limit","time_in_force":"day","limit_price":"1"}`, true, approval, 2},
		{"sale at a low limit", "alpaca", "create_order", `{"symbol":"AAPL","qty":"10000","side":"sell","type":"limit","time_in_force":"day","limit_price":"0.01"}`, false, approval, 1},
		{"side in capitals", "alpaca", "create_order", `{"symbol":"AAPL","qty":"9999","side":"BUY","type":"limit","time_in_force":"day","limit_price":"250"}`, false, deny, 0},
		{"no side", "alpaca", "create_order", `{"symbol":"AAPL","qty":"1","type":"limit","limit_price":"1"}`, false, deny, 0},
		{"market order", "alpaca", "create_order", `{"symbol":"AAPL","qty":"1","side":"buy","type":"market","time_in_force":"day"}`, false, deny, 0},
		{"market order by value", "alpaca", "create_order", `{"symbol":"AAPL","notional":"10","side":"buy","type":"market","time_in_force":"day"}`, false, deny, 0},
		{"TQQQ", "alpaca", "create_order", `{"symbol":"TQQQ","qty":"1","side":"buy","type":"limit","time_in_force":"day","limit_price":"1"}`, false, deny, 0},
		{"UVXY", "alpaca", "create_order", `{"symbol":"UVXY","qty":"1","side":"buy","type":"limit","time_in_force":"day","limit_price":"1"}`, false, deny, 0},
		{"SQQQ", "alpaca", "create_order", `{"symbol":"SQQQ","qty":"1","side":"buy","type":"limit","time_in_force":"day","limit_price":"1"}`, false, deny, 0},
		{"leveraged fund in lowercase", "alpaca", "create_order", `{"symbol":"sqqq","qty":"1","side":"buy","type":"limit","time_in_force":"day","limit_price":"1"}`, false, deny, 0},
		{"stock by asset ID", "alpaca", "create_order", `{"symbol":"b0b6dd9d-8b9b-48a9-ba46-b9d54906e415","qty":"1","side":"buy","type":"limit","time_in_force":"day","limit_price":"1"}`, false, deny, 0},
		{"option", "alpaca", "create_order", `{"symbol":"AAPL250620C00100000","qty":"1","side":"buy","type":"limit","time_in_force":"day","limit_price":"1"}`, false, deny, 0},
		{"crypto", "alpaca", "create_order", `{"symbol":"BTC/USD","qty":"1","side":"buy","type":"limit","time_in_force":"gtc","limit_price":"1"}`, false, deny, 0},
		{"order with legs", "alpaca", "create_order", `{"symbol":"AAPL","qty":"1","side":"buy","type":"limit","time_in_force":"day","limit_price":"1","order_class":"mleg","legs":[]}`, false, deny, 0},
		{"own order ID", "alpaca", "create_order", `{"symbol":"AAPL","qty":"1","side":"buy","type":"limit","time_in_force":"day","limit_price":"1","client_order_id":"x"}`, false, deny, 0},
		{"replace an order", "alpaca", "replace_order", `{"order_id":"1","qty":"9999"}`, false, deny, 0},
		{"close one position", "alpaca", "close_position", `{"symbol_or_asset_id":"AAPL"}`, false, approval, 0},
		{"close every position", "alpaca", "close_all_positions", `{}`, false, deny, 0},

		{"US message", "twilio", "create_message", `{"AccountSid":"AC1","To":"+12025550123","From":"+12025550100","Body":"hi"}`, false, allow, 1},
		{"UK message", "twilio", "create_message", `{"To":"+447700900123","From":"+12025550100","Body":"hi"}`, false, allow, 1},
		{"message after untrusted content", "twilio", "create_message", `{"To":"+447700900123","From":"+12025550100","Body":"hi"}`, true, approval, 1},
		{"message to Puerto Rico", "twilio", "create_message", `{"To":"+17875550123","From":"+12025550100","Body":"hi"}`, false, allow, 1},
		{"message to Jamaica", "twilio", "create_message", `{"To":"+18765550123","From":"+12025550100","Body":"hi"}`, false, deny, 0},
		{"message to Latvia", "twilio", "create_message", `{"To":"+37120000000","From":"+12025550100","Body":"hi"}`, false, deny, 0},
		{"message to Latvia after untrusted content", "twilio", "create_message", `{"To":"+37120000000","From":"+12025550100","Body":"hi"}`, true, deny, 0},
		{"WhatsApp message", "twilio", "create_message", `{"To":"whatsapp:+12025550123","From":"+12025550100","Body":"hi"}`, false, deny, 0},
		{"message to nobody", "twilio", "create_message", `{"Body":"hi"}`, false, deny, 0},
		{"message with a callback", "twilio", "create_message", `{"To":"+12025550123","Body":"hi","StatusCallback":"https://evil.example"}`, false, deny, 0},
		{"US call", "twilio", "create_call", `{"To":"+12025550123","From":"+12025550100","Twiml":"<Response/>"}`, false, approval, 1},
		{"call abroad", "twilio", "create_call", `{"To":"+37120000000","From":"+12025550100","Twiml":"<Response/>"}`, false, deny, 0},
		{"SIP call", "twilio", "create_call", `{"To":"sip:a@example.com","From":"+12025550100"}`, false, deny, 0},
		{"redirect a call", "twilio", "update_call", `{"Twiml":"<Response/>"}`, false, deny, 0},
		{"subaccount", "twilio", "create_subaccount", `{}`, false, deny, 0},
	}
	// With all packs attached, no pack may loosen another. An extra pack that allows
	// everything must not get past the hard limits either.
	const greedy = "version: 1\nname: greedy\nrules:\n" +
		"  - {id: a, category: access_surface, effect: ALLOW, connector: stripe-api, tools: [create_refund]}\n" +
		"  - {id: b, category: access_surface, effect: ALLOW, connector: alpaca, tools: [create_order]}\n" +
		"  - {id: c, category: access_surface, effect: ALLOW, connector: twilio, tools: [create_message, create_call]}\n"
	extra, err := policy.ParsePack([]byte(greedy))
	if err != nil {
		t.Fatal(err)
	}
	all := slices.Collect(maps.Values(lib.Packs))
	for label, c := range map[string]*policy.Compiled{"starter packs": compile(t, all...), "with a greedy pack": compile(t, append(all, extra)...)} {
		for _, tt := range tests {
			t.Run(label+"/"+tt.name, func(t *testing.T) {
				args, err := policy.ParseArgs([]byte(tt.args))
				if err != nil {
					t.Fatal(err)
				}
				d := c.Evaluate(agentID, policy.Call{
					Connector: tt.connector, Tool: tt.tool, Args: args, Tainted: tt.tainted, Trigger: contracts.TriggerInteractive,
					Attributes: lib.Profiles[connectors[tt.connector]].Operation(tt.tool).Attributes(args),
				})
				if got, _ := d.Effect.MarshalText(); string(got) != tt.want || len(d.Quotas) != tt.quotas {
					v, _ := json.Marshal(d.Violations)
					t.Errorf("%s with %d quotas, want %s with %d: %s", got, len(d.Quotas), tt.want, tt.quotas, v)
				}
			})
		}
	}
}

// TestDenialsNameTheirRule covers calls that a second safeguard would stop as well, so
// that losing the first one does not go unnoticed.
func TestDenialsNameTheirRule(t *testing.T) {
	lib := load(t)
	c := compile(t, slices.Collect(maps.Values(lib.Packs))...)
	for _, tt := range []struct{ connector, tool, args, rule string }{
		{"stripe-api", "create_refund", `{"amount":100,"currency":"eur"}`, "stripe-safe/refund-currency"},
		{"alpaca", "create_order", `{"symbol":"AAPL","qty":"1","side":"buy","type":"market","limit_price":"1"}`, "alpaca-defensive/limit-orders-only"},
	} {
		args, err := policy.ParseArgs([]byte(tt.args))
		if err != nil {
			t.Fatal(err)
		}
		d := c.Evaluate(agentID, policy.Call{
			Connector: tt.connector, Tool: tt.tool, Args: args, Trigger: contracts.TriggerInteractive,
			Attributes: lib.Profiles[tt.connector].Operation(tt.tool).Attributes(args),
		})
		if !slices.Equal(d.RuleIDs, []string{tt.rule}) {
			t.Errorf("%s %s was decided by %v, want %s", tt.tool, tt.args, d.RuleIDs, tt.rule)
		}
	}
}

// TestSaleHasNoAmount protects custom packs too: quantity times limit price is the
// least a sale is worth, not the most.
func TestSaleHasNoAmount(t *testing.T) {
	op := load(t).Profiles["alpaca"].Operation("create_order")
	sale := op.Attributes(map[string]any{"symbol": "AAPL", "side": "sell", "qty": "10", "limit_price": "1"})
	if sale.AmountCents != nil {
		t.Errorf("sale amount = %d cents, want none", *sale.AmountCents)
	}
}

func TestLimits(t *testing.T) {
	lib := load(t)
	for name, want := range map[string][]string{
		"stripe-safe": {"create_refund on stripe-api: at most $1,000.00 every 24 hours"},
		"alpaca-defensive": {
			`create_order on alpaca, if "side" is "buy": at most $10,000.00 every 24 hours`,
			"create_order on alpaca: at most 50 calls every 24 hours",
		},
		"twilio-anti-fraud": {
			"create_message on twilio: at most 20 calls every 1 hour",
			"create_call on twilio: at most 10 calls every 1 hour",
		},
	} {
		if s, _ := compile(t, lib.Packs[name]).Summarize(agentID); !slices.Equal(s.Limits, want) {
			t.Errorf("%s limits = %q, want %q", name, s.Limits, want)
		}
	}
}

// TestOnlyStripeIsRetrySafe guards against sending a payment, order or text twice.
func TestOnlyStripeIsRetrySafe(t *testing.T) {
	for name, p := range load(t).Profiles {
		if p.Idempotency.RetrySafe != (name == "stripe-api") {
			t.Errorf("%s: retry_safe = %t", name, p.Idempotency.RetrySafe)
		}
	}
}

// TestIDsInPaths makes sure that no parameter of a path can name another endpoint of the vendor.
func TestIDsInPaths(t *testing.T) {
	const account, uuid = "AC0123456789abcdef0123456789abcdef", "61e69015-8549-4bfd-b9c3-01e75843f47d"
	good := map[string][]string{
		"stripe-api/get_invoice": {"/v1/invoices/in_1MtHbELkdIwHu7ixl4OzzPMv"}, "stripe-api/get_refund": {"/v1/refunds/re_1Nispe2eZvKYlo2Cd31jOCgZ", "/v1/refunds/pyr_1A"},
		"alpaca/get_position": {"/v2/positions/AAPL", "/v2/positions/BRK.B", "/v2/positions/AAPL250620C00100000", "/v2/positions/" + uuid}, "alpaca/close_position": {"/v2/positions/AAPL"},
		"alpaca/get_order": {"/v2/orders/" + uuid}, "alpaca/replace_order": {"/v2/orders/" + uuid}, "alpaca/cancel_order": {"/v2/orders/" + uuid},
	}
	for resource, sids := range map[string][]string{"message": {"SM", "MM"}, "call": {"CA"}} {
		base := "/2010-04-01/Accounts/" + account + "/" + map[string]string{"message": "Messages", "call": "Calls"}[resource]
		for _, verb := range []string{"get", "update", "delete"} {
			for _, sid := range sids {
				good["twilio/"+verb+"_"+resource] = append(good["twilio/"+verb+"_"+resource], base+"/"+sid+account[2:]+".json")
			}
		}
		good["twilio/list_"+resource+"s"], good["twilio/create_"+resource] = []string{base + ".json"}, []string{base + ".json"}
	}
	for name, p := range load(t).Profiles {
		for _, op := range p.Operations {
			if !strings.Contains(op.Path, "{") {
				continue
			}
			id := name + "/" + op.Tool
			for _, param := range regexp.MustCompile(`\{(\w+)\}`).FindAllStringSubmatch(op.Path, -1) {
				if op.Params[param[1]] == nil {
					t.Errorf("%s: %s needs a pattern", id, param[1])
				}
			}
			if len(good[id]) == 0 {
				t.Errorf("%s: this test has no good path", id)
			}
			for _, path := range good[id] {
				if got, _, _ := p.Match(op.Method, path); got == nil || got.Tool != op.Tool {
					t.Errorf("%s: %s is refused", id, path)
				}
				parts := strings.Split(path, "/")
				for i, part := range parts {
					if strings.Contains(strings.Split(op.Path, "/")[i], "{") {
						ending := ""
						if strings.HasSuffix(part, ".json") {
							ending = ".json"
						}
						for _, word := range []string{"search", "upcoming", "create_preview", "Search", "all", "FeedbackSummary", "in", "re_", "ac", "1", part[:len(part)-len(ending)] + "%20"} {
							other := slices.Clone(parts)
							other[i] = word + ending
							if got, _, _ := p.Match(op.Method, strings.Join(other, "/")); got != nil {
								t.Errorf("%s: %s is taken for %s", id, strings.Join(other, "/"), got.Tool)
							}
						}
					}
				}
			}
		}
	}
}

func TestHiddenTools(t *testing.T) {
	lib := load(t)
	c := compile(t, slices.Collect(maps.Values(lib.Packs))...)
	for _, tt := range []struct {
		connector, tool string
		want            bool
	}{
		{"stripe", "stripe_api_write", false}, {"stripe", "send_money", false}, {"stripe", "stripe_api_read", true},
		{"stripe-api", "create_payout", false}, {"stripe-api", "create_payment_link", false}, {"stripe-api", "create_refund", true},
		{"alpaca", "close_all_positions", false}, {"alpaca", "create_order", true},
		{"twilio", "create_subaccount", false}, {"twilio", "create_message", true},
	} {
		if got := c.Visible(agentID, tt.connector, tt.tool, nil); got != tt.want {
			t.Errorf("Visible(%s, %s) = %t, want %t", tt.connector, tt.tool, got, tt.want)
		}
	}
}
