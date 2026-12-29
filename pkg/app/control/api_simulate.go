package control

import (
	"encoding/json"
	"strings"

	"github.com/authreins/ztg/internal/policy"
	"github.com/authreins/ztg/pkg/contracts"
)

const maxTool = 200

// simulation is what a policy says about a call. It has the terms of the audit log.
type simulation struct {
	Decision contracts.Effect `json:"decision"`
	// Mode says whether the decision counts. In shadow mode the call would run anyway.
	Mode       contracts.Mode        `json:"mode"`
	DenyStatus contracts.DenyStatus  `json:"deny_status,omitempty"`
	Retryable  bool                  `json:"retryable_with_modification"`
	Violations []contracts.Violation `json:"violations"`
	RuleIDs    []string              `json:"rule_ids"`
	// Limits are the quotas that the call would count against.
	Limits []limit `json:"limits"`
}

type limit struct {
	ID            string               `json:"id"`
	Scope         contracts.QuotaScope `json:"scope"`
	WindowSeconds int64                `json:"window_seconds"`
	MaxCalls      *int64               `json:"max_calls,omitempty"`
	MaxCents      *contracts.Cents     `json:"max_cents,omitempty"`
	Currency      string               `json:"currency,omitempty"`
}

// simulate says what would happen to a call, without making it. It evaluates the rules just
// as a runtime does, but ignores kill-switches and what the quotas have used up already.
func (a *App) simulate(r *request) (any, error) {
	in, err := decode[struct {
		Agent     string            `json:"agent"`
		Connector string            `json:"connector"`
		Tool      string            `json:"tool"`
		Args      json.RawMessage   `json:"args"`
		Trigger   contracts.Trigger `json:"trigger"`
		// Groups are those of the person behind a shared bot.
		Groups  []string `json:"groups"`
		Tainted bool     `json:"tainted"`
	}](r)
	if err != nil {
		return nil, err
	}
	switch {
	case !policy.ValidSlug(in.Agent):
		return nil, invalid("agent must be the slug of an agent.")
	case !policy.ValidSlug(in.Connector):
		return nil, invalid("connector must be the slug of a connector.")
	case strings.TrimSpace(in.Tool) == "":
		return nil, invalid("tool is required.")
	case in.Trigger == 0:
		return nil, invalid("trigger is required: interactive, cron or webhook.")
	}
	if err := checkText("tool", in.Tool, maxTool); err != nil {
		return nil, err
	}
	args, err := policy.ParseArgs(in.Args)
	if err != nil {
		return nil, invalid("args must be a JSON object, with whole numbers of at most 64 bits.")
	}
	agent, err := a.store.Agent(r.Context(), in.Agent)
	if err != nil {
		return nil, err
	}
	if len(in.Groups) > 0 && agent.CallerMode != contracts.CallerSharedBot {
		return nil, invalid("Only a shared bot acts for other people.")
	}
	p, err := a.policies(r)
	if err != nil {
		return nil, err
	}

	// shortcut: uses the built-in profile with the connector's name, revisit when connectors
	// are saved with a profile of their own.
	profile := a.library.Profiles[in.Connector]
	op := profile.Operation(in.Tool)
	attrs := op.Attributes(args)
	call := policy.Call{Connector: in.Connector, Tool: in.Tool, Args: args, Attributes: attrs, Groups: in.Groups, Trigger: in.Trigger, Tainted: in.Tainted}
	answer := struct {
		// Known says whether a Connector Profile describes the tool. If not, it counts as a
		// write with an unknown amount.
		Known         bool             `json:"known"`
		ActionClass   string           `json:"action_class"`
		Untrusted     bool             `json:"untrusted"`
		Amount        *contracts.Cents `json:"amount_cents,omitempty"`
		Currency      string           `json:"currency,omitempty"`
		Symbol        string           `json:"symbol,omitempty"`
		OrderType     string           `json:"order_type,omitempty"`
		CountryPrefix string           `json:"country_prefix,omitempty"`
		// Published and Draft are null if there is no such policy, or if it cannot be read.
		Published *simulation `json:"published"`
		Draft     *simulation `json:"draft"`
		Problem   string      `json:"problem,omitempty"`
	}{
		Known: profile.Knows(in.Tool), ActionClass: attrs.ActionClass, Untrusted: op.Untrusted, Amount: attrs.AmountCents, Currency: attrs.Currency,
		Symbol: attrs.Symbol, OrderType: attrs.OrderType, CountryPrefix: attrs.CountryPrefix, Problem: p.problem,
	}
	if p.published != nil {
		answer.Published = simulateWith(p.published, agent.ID, call)
	}
	if p.draft != nil {
		answer.Draft = simulateWith(p.draft, agent.ID, call)
	}
	return answer, nil
}

func simulateWith(c *policy.Compiled, agent contracts.AgentID, call policy.Call) *simulation {
	d := c.Evaluate(agent, call)
	s := &simulation{Decision: d.Effect, Mode: d.Mode, DenyStatus: d.Status, Retryable: d.Retryable, Violations: d.Violations, RuleIDs: d.RuleIDs, Limits: []limit{}}
	var tooBig []string
	for _, q := range d.Quotas {
		s.Limits = append(s.Limits, limit{q.ID, q.Scope, q.WindowSeconds, q.MaxCalls, q.MaxCents, q.Currency})
		if q.MaxCalls != nil && *q.MaxCalls < 1 || q.MaxCents != nil && *call.Attributes.AmountCents > *q.MaxCents {
			tooBig = append(tooBig, q.ID)
			s.Violations = append(s.Violations, contracts.Violation{RuleID: q.ID, Message: "this limit has no room for the call, even when nothing else has used it"})
		}
	}
	if len(tooBig) > 0 {
		s.Decision, s.DenyStatus, s.RuleIDs = contracts.EffectDeny, contracts.StatusQuotaExceeded, tooBig
	}
	return s
}
