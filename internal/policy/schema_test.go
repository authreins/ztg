package policy

import (
	"strings"
	"testing"
)

const validPack = `
version: 1
name: stripe-safe
connector: stripe
rules:
  - id: small-refunds
    category: access_surface
    effect: ALLOW
    tools: [create_refund]
quotas:
  - id: daily
    tools: [create_refund]
    window: 24h
    max_cents: 50000
    currency: usd
`

func TestParsePack(t *testing.T) {
	if _, err := ParsePack([]byte(validPack)); err != nil {
		t.Fatalf("valid pack rejected: %v", err)
	}
	tests := []struct{ name, old, new, wantErr string }{
		{"unknown field", "version: 1", "version: 1\nextra: 1", "extra"},
		{"misspelled rule field", "effect: ALLOW", "efect: ALLOW", "efect"},
		{"wrong version", "version: 1", "version: 2", "version"},
		{"effect left out", "    effect: ALLOW\n", "", "effect"},
		{"unknown effect", "effect: ALLOW", "effect: PERMIT", "PERMIT"},
		{"category left out", "    category: access_surface\n", "", "category"},
		{"quota written as a rule", "category: access_surface", "category: velocity_quota", "quotas"},
		{"no tools", "tools: [create_refund]\nquotas", "tools: []\nquotas", "tools"},
		{"blank tool", "tools: [create_refund]\nquotas", "tools: [\"\"]\nquotas", "blank"},
		{"partial wildcard", "tools: [create_refund]\nquotas", "tools: [create_*]\nquotas", "create_*"},
		{"blank condition", "effect: ALLOW", "effect: ALLOW\n    when:", "blank"},
		{"empty condition", "effect: ALLOW", "effect: ALLOW\n    when: \"\"", "blank"},
		{"blank groups", "effect: ALLOW", "effect: ALLOW\n    groups:", "blank"},
		{"empty groups", "effect: ALLOW", "effect: ALLOW\n    groups: []", "groups"},
		{"wildcard connector", "connector: stripe", "connector: \"*\"", "connector"},
		{"bad rule ID", "id: small-refunds", "id: Small Refunds", "id"},
		{"duplicate ID", "id: daily", "id: small-refunds", "small-refunds"},
		{"reserved name", "name: stripe-safe", "name: org", "name"},
		{"no name", "name: stripe-safe\n", "", "name"},
		{"no connector", "connector: stripe\n", "", "connector"},
		{"fractional cents", "max_cents: 50000", "max_cents: 500.5", "whole number"},
		{"exponent cents", "max_cents: 50000", "max_cents: 5e4", "whole number"},
		{"negative cents", "max_cents: 50000", "max_cents: -1", "max_cents"},
		{"money cap without a currency", "    currency: usd\n", "", "currency"},
		{"bad currency", "currency: usd", "currency: dollars", "currency"},
		{"currency without a money cap", "max_cents: 50000", "max_calls: 5", "currency"},
		{"no cap at all", "    max_cents: 50000\n    currency: usd\n", "", "max_"},
		{"no window", "    window: 24h\n", "", "window"},
		{"sub-second window", "window: 24h", "window: 1500ms", "window"},
		{"second document", "version: 1", "version: 1\n---\nversion: 1", ""},
		{"empty", validPack, "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if strings.Count(validPack, tt.old) != 1 {
				t.Fatalf("fixture must contain %q once", tt.old)
			}
			_, err := ParsePack([]byte(strings.Replace(validPack, tt.old, tt.new, 1)))
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error = %v, want one mentioning %q", err, tt.wantErr)
			}
		})
	}
}

// The pack's connector is only a default, so one pack can cover several connectors.
func TestPackRuleConnector(t *testing.T) {
	own := strings.Replace(validPack, "effect: ALLOW", "effect: ALLOW\n    connector: github", 1)
	d, err := ParsePack([]byte(own))
	if err != nil {
		t.Fatal(err)
	}
	if d.Rules[0].Connector != "github" || d.Quotas[0].Connector != "stripe" {
		t.Errorf("connectors = %q, %q; want github, stripe", d.Rules[0].Connector, d.Quotas[0].Connector)
	}
	noDefault := strings.Replace(own, "connector: stripe\n", "", 1)
	if _, err := ParsePack([]byte(noDefault)); err == nil {
		t.Error("a quota with no connector was accepted")
	}
}

func TestQuotaOverAllConnectors(t *testing.T) {
	d, err := ParsePack([]byte(strings.Replace(validPack, "id: daily", "id: daily\n    all_connectors: true", 1)))
	if err != nil {
		t.Fatal(err)
	}
	if d.Rules[0].Connector != "stripe" || d.Quotas[0].Connector != "" {
		t.Errorf("connectors = %q, %q; want stripe and none", d.Rules[0].Connector, d.Quotas[0].Connector)
	}
	for _, bad := range []string{
		strings.Replace(validPack, "id: daily", "id: daily\n    all_connectors: true\n    connector: stripe", 1),
		strings.Replace(validPack, "effect: ALLOW", "effect: ALLOW\n    all_connectors: true", 1), // a rule could allow too much
	} {
		if _, err := ParsePack([]byte(bad)); err == nil {
			t.Errorf("accepted:\n%s", bad)
		}
	}
}

func TestZeroCapsAreValid(t *testing.T) {
	if _, err := ParsePack([]byte(strings.Replace(validPack, "max_cents: 50000", "max_cents: 0", 1))); err != nil {
		t.Errorf("a cap of zero must be allowed: %v", err)
	}
}

func TestOnlyPacksCanAllow(t *testing.T) {
	const doc = "version: 1\nrules:\n  - {id: r, category: access_surface, effect: %, tools: [x]}\n"
	for effect, ok := range map[string]bool{"ALLOW": false, "REQUIRE_APPROVAL": true, "DENY": true} {
		in := []byte(strings.Replace(doc, "%", effect, 1))
		if _, err := ParseGuardrails(in); (err == nil) != ok {
			t.Errorf("guardrail with %s: error = %v, want ok = %v", effect, err, ok)
		}
		if _, err := ParseOverrides(in); (err == nil) != ok {
			t.Errorf("override with %s: error = %v, want ok = %v", effect, err, ok)
		}
	}
}

func TestGuardrailConnectorMustBeAName(t *testing.T) {
	const doc = "version: 1\nrules:\n  - {id: r, category: access_surface, effect: DENY, tools: [x], connector: '*'}\n"
	if _, err := ParseGuardrails([]byte(doc)); err == nil {
		t.Error("a deny rule that can never match was accepted")
	}
}

func TestOversizedDocumentRejected(t *testing.T) {
	if _, err := ParsePack([]byte(validPack + strings.Repeat("#", maxDocumentBytes))); err == nil {
		t.Error("oversized document accepted")
	}
}
