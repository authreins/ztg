package policy

import (
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"strings"

	"github.com/authreins/ztg/pkg/contracts"
)

// ToolChoice is what an operator says about a tool of an upstream that has no built-in
// Connector Profile.
type ToolChoice struct {
	Tool string `json:"tool"`
	// Method and Path are for OpenAPI only.
	Method string `json:"method"`
	Path   string `json:"path"`
	// Action is read, write or delete.
	Action string `json:"action"`
	// Trusted says that the answers never hold text written by outsiders.
	Trusted bool `json:"trusted"`
	// AmountField is the argument with the money at stake, in the unit AmountUnit: "minor"
	// for cents, or "whole" for dollars.
	AmountField string `json:"amount_field"`
	AmountUnit  string `json:"amount_unit"`
	// The currency is in an argument, or is always the same.
	CurrencyField string `json:"currency_field"`
	Currency      string `json:"currency"`
}

// DraftConnector writes a Connector Profile and a Policy Pack for the operator to check:
// reads are allowed, writes need approval and deletes are denied. A tool without a choice is
// in neither, so it stays denied.
func DraftConnector(connector, profile string, kind contracts.ConnectorKind, choices []ToolChoice) (profileYAML, packYAML string, err error) {
	if len(choices) == 0 {
		return "", "", errors.New("say something about at least one tool")
	}
	name, err := kind.MarshalText()
	if err != nil {
		return "", "", err
	}
	var p, pack strings.Builder
	_, _ = fmt.Fprintf(&p, "version: 1\nname: %s\nkind: %s\nidempotency: {strategy: none}\noperations:\n", quote(profile), name)
	byAction := map[string][]string{}
	for _, c := range choices {
		if err := checkToolName(c.Tool); err != nil {
			return "", "", fmt.Errorf("tool %.40q: %w", c.Tool, err)
		}
		class := ActionWrite
		switch c.Action {
		case "read":
			class = ActionRead
		case "write", "delete":
		default:
			return "", "", fmt.Errorf("tool %.40q: the action must be read, write or delete", c.Tool)
		}
		byAction[c.Action] = append(byAction[c.Action], quote(c.Tool))
		_, _ = fmt.Fprintf(&p, "  - tool: %s\n", quote(c.Tool))
		for _, f := range [][2]string{{"method", c.Method}, {"path", c.Path}} {
			if f[1] != "" {
				_, _ = fmt.Fprintf(&p, "    %s: %s\n", f[0], quote(f[1]))
			}
		}
		_, _ = fmt.Fprintf(&p, "    action_class: %s\n", class)
		if !c.Trusted {
			p.WriteString("    untrusted: true\n")
		}
		switch {
		case c.AmountField == "" && c.AmountUnit == "":
		case c.AmountField != "" && c.AmountUnit == "minor":
			_, _ = fmt.Fprintf(&p, "    amount: {minor_units: %s}\n", quote(c.AmountField))
		case c.AmountField != "" && c.AmountUnit == "whole":
			_, _ = fmt.Fprintf(&p, "    amount: {product: [%s]}\n", quote(c.AmountField))
		default:
			return "", "", fmt.Errorf("tool %.40q: an amount needs a field, and minor or whole as its unit", c.Tool)
		}
		switch {
		case c.CurrencyField != "" && c.Currency != "":
			return "", "", fmt.Errorf("tool %.40q: the currency is either in a field or always the same", c.Tool)
		case c.CurrencyField != "":
			_, _ = fmt.Fprintf(&p, "    currency: {field: %s}\n", quote(c.CurrencyField))
		case c.Currency != "":
			if !currencyPattern.MatchString(c.Currency) {
				return "", "", fmt.Errorf("tool %.40q: a currency has three capital letters, such as USD", c.Tool)
			}
			_, _ = fmt.Fprintf(&p, "    currency: {value: %s}\n", c.Currency)
		}
	}
	_, _ = fmt.Fprintf(&pack, "version: 1\nname: %s\nconnector: %[1]s\nrules:\n", quote(connector))
	for _, r := range []struct{ action, id, category, effect, reason string }{
		{"delete", "deletes", "access_surface", "DENY", "deleting is blocked"},
		{"write", "writes", "hitl_escalation", "REQUIRE_APPROVAL", "a person must approve this change"},
		{"read", "reads", "access_surface", "ALLOW", ""},
	} {
		tools := byAction[r.action]
		if len(tools) == 0 {
			continue
		}
		_, _ = fmt.Fprintf(&pack, "  - id: %s\n    category: %s\n    effect: %s\n    tools: [%s]\n", r.id, r.category, r.effect, strings.Join(tools, ", "))
		if r.reason != "" {
			_, _ = fmt.Fprintf(&pack, "    reason: %s\n", r.reason)
		}
	}
	// What an operator typed can still be wrong, and must not come back as a good draft.
	if _, err := ParseProfile([]byte(p.String())); err != nil {
		return "", "", err
	}
	if _, err := ParsePack([]byte(pack.String())); err != nil {
		return "", "", err
	}
	return p.String(), pack.String(), nil
}

// quote writes text as a JSON string, which is also a YAML string.
func quote(s string) string {
	b, _ := jsontext.AppendQuote(nil, s) // the error only says that s was not UTF-8
	return string(b)
}
