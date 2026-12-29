package policy

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"fmt"
	"strconv"
	"strings"

	"github.com/authreins/ztg/pkg/contracts"
)

// Call is one tool call, as the policy sees it.
type Call struct {
	Connector string
	Tool      string
	// Args must come from ParseArgs.
	Args       map[string]any
	Attributes Attributes
	Groups     []string
	Trigger    contracts.Trigger
	Tainted    bool
}

// Decision is the outcome for one call. The zero value denies.
type Decision struct {
	Effect     contracts.Effect
	Mode       contracts.Mode
	Status     contracts.DenyStatus
	Retryable  bool
	Violations []contracts.Violation
	// RuleIDs are the rules that decided the effect.
	RuleIDs []string
	// Quotas must all have room before the call may run.
	Quotas []contracts.Quota
}

// Evaluate decides one call. An explicit deny wins, then approval, then allow, and a
// call that no pack grants is denied.
func (c *Compiled) Evaluate(agent contracts.AgentID, call Call) Decision {
	a := c.agents[agent]
	if a == nil {
		return denied(contracts.ModeEnforce, false, contracts.Violation{Message: "unknown agent"})
	}
	trigger, err := call.Trigger.MarshalText()
	if err != nil {
		return denied(a.mode, false, contracts.Violation{Message: "unknown trigger"})
	}
	args := call.Args
	if args == nil {
		args = map[string]any{}
	}
	vars := map[string]any{"args": args, "call": call.Attributes.values(), "trigger": string(trigger), "tainted": call.Tainted}

	var (
		denials, evalErrors []contracts.Violation
		denyIDs             []string
		held                [contracts.EffectAllow + 1][]string
		granted             bool
		denyFixable         = true  // every deny depends on the arguments
		grantFixable        = false // some grant failed only on the arguments
	)
	for _, r := range a.rules {
		if !matches(r.Match, call.Connector, call.Tool, call.Groups) {
			continue
		}
		ok, evalErr := r.when.eval(vars)
		usesInput := r.when != nil && r.when.usesInput
		switch {
		case evalErr != nil:
			evalErrors = append(evalErrors, evalErr.violation(r.ID))
		case !ok:
			grantFixable = grantFixable || r.Grants && usesInput
		case r.Effect == contracts.EffectDeny:
			reason := r.Reason
			if reason == "" {
				reason = "blocked by policy"
			}
			denials = append(denials, contracts.Violation{RuleID: r.ID, Message: reason})
			denyIDs = append(denyIDs, r.ID)
			denyFixable = denyFixable && usesInput
		default:
			held[r.Effect] = append(held[r.Effect], r.ID)
			granted = granted || r.Grants
		}
	}
	if len(denials) > 0 {
		d := denied(a.mode, denyFixable, denials...)
		d.RuleIDs = denyIDs
		return d
	}
	if len(evalErrors) > 0 {
		return evalFailed(a.mode, evalErrors...)
	}
	if !granted {
		return denied(a.mode, grantFixable, contracts.Violation{Message: "no rule allows this call"})
	}

	d := Decision{Effect: contracts.EffectAllow, Mode: a.mode}
	if len(held[contracts.EffectRequireApproval]) > 0 {
		d.Effect = contracts.EffectRequireApproval
	}
	d.RuleIDs = held[d.Effect]
	for _, q := range a.quotas {
		if !matches(q.Match, call.Connector, call.Tool, call.Groups) {
			continue
		}
		ok, evalErr := q.when.eval(vars)
		if evalErr != nil {
			return evalFailed(a.mode, evalErr.violation(q.ID))
		}
		if !ok {
			continue
		}
		if q.MaxCents != nil {
			amount, currency := call.Attributes.AmountCents, call.Attributes.Currency
			switch {
			case amount == nil:
				return evalFailed(a.mode, (&evalError{"amount_cents"}).violation(q.ID))
			case currency == "":
				return evalFailed(a.mode, (&evalError{"currency"}).violation(q.ID))
			case *amount < 0:
				return denied(a.mode, true, contracts.Violation{RuleID: q.ID, Field: "amount_cents", Message: "the amount must not be negative"})
			case !strings.EqualFold(currency, q.Currency):
				return denied(a.mode, true, contracts.Violation{RuleID: q.ID, Field: "currency", Message: "only " + q.Currency + " is allowed"})
			}
		}
		d.Quotas = append(d.Quotas, q.Quota)
	}
	return d
}

func denied(mode contracts.Mode, retryable bool, v ...contracts.Violation) Decision {
	return Decision{Mode: mode, Status: contracts.StatusPolicyDenied, Retryable: retryable, Violations: v}
}

func evalFailed(mode contracts.Mode, v ...contracts.Violation) Decision {
	return Decision{Mode: mode, Status: contracts.StatusRuleEvalError, Retryable: true, Violations: v}
}

// Visible reports whether tools/list may show a tool. A deny that depends on the call
// leaves the tool visible. The lockfile check is the caller's.
func (c *Compiled) Visible(agent contracts.AgentID, connector, tool string, groups []string) bool {
	a := c.agents[agent]
	if a == nil {
		return false
	}
	granted := false
	for _, r := range a.rules {
		if !matches(r.Match, connector, tool, groups) {
			continue
		}
		if r.Effect == contracts.EffectDeny && r.when == nil {
			return false
		}
		granted = granted || r.Grants
	}
	return granted
}

// ParseArgs decodes tool arguments for evaluation. It rejects duplicate keys, which an
// upstream could read differently, and keeps integers exact. No input means no
// arguments.
func ParseArgs(raw []byte) (map[string]any, error) {
	if len(raw) == 0 {
		return map[string]any{}, nil
	}
	if v := jsontext.Value(raw); !v.IsValid() || v.Kind() != '{' {
		return nil, errArgs
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var args map[string]any
	if err := dec.Decode(&args); err != nil {
		return nil, errArgs
	}
	if err := convertNumbers(args); err != nil {
		return nil, err
	}
	if err := CheckNoTwins(args); err != nil {
		return nil, err
	}
	return args, nil
}

// CheckNoTwins refuses an object, at any depth, with two names that differ only in case. Some
// servers take them for the same one, and could use the value that no rule has looked at.
func CheckNoTwins(v any) error {
	switch v := v.(type) {
	case map[string]any:
		seen := make(map[string]bool, len(v))
		for name, el := range v {
			folded := strings.ToLower(strings.ToUpper(name)) // both, for letters such as the long s
			if seen[folded] {
				return fmt.Errorf("%.100q is there more than once", name)
			}
			seen[folded] = true
			if err := CheckNoTwins(el); err != nil {
				return err
			}
		}
	case []any:
		for _, el := range v {
			if err := CheckNoTwins(el); err != nil {
				return err
			}
		}
	}
	return nil
}

func convertNumbers(v any) error {
	convert := func(el any) (any, error) {
		n, ok := el.(json.Number)
		if !ok {
			return el, convertNumbers(el)
		}
		if strings.ContainsAny(n.String(), ".eE") {
			return n.Float64()
		}
		return strconv.ParseInt(n.String(), 10, 64)
	}
	var err error
	switch v := v.(type) {
	case map[string]any:
		for k, el := range v {
			if v[k], err = convert(el); err != nil {
				return err
			}
		}
	case []any:
		for i, el := range v {
			if v[i], err = convert(el); err != nil {
				return err
			}
		}
	}
	return nil
}
