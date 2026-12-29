package control

import (
	"context"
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
	Reads  reading `json:"reads"`
}

// reading is what the policy's Connector Profile makes of the call.
type reading struct {
	// Known says whether the profile describes the tool. If not, it counts as a write with an
	// unknown amount.
	Known         bool             `json:"known"`
	ActionClass   string           `json:"action_class"`
	Untrusted     bool             `json:"untrusted"`
	Amount        *contracts.Cents `json:"amount_cents,omitempty"`
	Currency      string           `json:"currency,omitempty"`
	Symbol        string           `json:"symbol,omitempty"`
	OrderType     string           `json:"order_type,omitempty"`
	CountryPrefix string           `json:"country_prefix,omitempty"`
}

func newReading(p *policy.Profile, op policy.Operation, a policy.Attributes) reading {
	return reading{p.Knows(op.Tool), a.ActionClass, op.Untrusted, a.AmountCents, a.Currency, a.Symbol, a.OrderType, a.CountryPrefix}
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
	in, err := decode[SimulatedCall](r)
	if err != nil {
		return nil, err
	}
	return a.simulateCall(r.Context(), r.tenant, in)
}

// SimulatedCall is a call to try out.
type SimulatedCall struct {
	Agent     string            `json:"agent"`
	Connector string            `json:"connector"`
	Tool      string            `json:"tool"`
	Args      json.RawMessage   `json:"args"`
	Trigger   contracts.Trigger `json:"trigger"`
	// Groups are those of the person behind a shared bot.
	Groups  []string `json:"groups"`
	Tainted bool     `json:"tainted"`
}

func (a *App) simulateCall(ctx context.Context, id contracts.TenantID, in SimulatedCall) (any, error) {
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
	agent, err := a.store.Agent(ctx, in.Agent)
	if err != nil {
		return nil, err
	}
	if len(in.Groups) > 0 && agent.CallerMode != contracts.CallerSharedBot {
		return nil, invalid("Only a shared bot acts for other people.")
	}
	p, err := a.policies(ctx, id)
	if err != nil {
		return nil, err
	}

	call := policy.Call{Connector: in.Connector, Tool: in.Tool, Args: args, Groups: in.Groups, Trigger: in.Trigger, Tainted: in.Tainted}
	answer := struct {
		// Published and Draft are null if there is no such policy, or if it cannot be read.
		Published *simulation `json:"published"`
		Draft     *simulation `json:"draft"`
		Problem   string      `json:"problem,omitempty"`
	}{Problem: p.problem}
	if p.published != nil {
		answer.Published = simulateWith(p.published, agent.ID, call)
	}
	if p.draft != nil {
		answer.Draft = simulateWith(p.draft, agent.ID, call)
	}
	return answer, nil
}

func simulateWith(c *policy.Compiled, agent contracts.AgentID, call policy.Call) *simulation {
	connector := c.Connector(call.Connector)
	var profile *policy.Profile
	if connector != nil {
		profile = connector.Profile
	}
	op := profile.Operation(call.Tool)
	call.Attributes = op.Attributes(call.Args)
	d := c.Evaluate(agent, call)
	s := &simulation{Reads: newReading(profile, op, call.Attributes), Decision: d.Effect, Mode: d.Mode, DenyStatus: d.Status, Retryable: d.Retryable, Violations: d.Violations, RuleIDs: d.RuleIDs, Limits: []limit{}}
	var tooBig []string
	for _, q := range d.Quotas {
		s.Limits = append(s.Limits, limit{q.ID, q.Scope, q.WindowSeconds, q.MaxCalls, q.MaxCents, q.Currency})
		if q.MaxCalls != nil && *q.MaxCalls < 1 || q.MaxCents != nil && *call.Attributes.AmountCents > *q.MaxCents {
			tooBig = append(tooBig, q.ID)
			s.Violations = append(s.Violations, contracts.Violation{RuleID: q.ID, Message: "this limit has no room for the call, even when nothing else has used it"})
		}
	}
	if connector.ApprovedSHA256(call.Tool) == "" {
		// The lockfile is no part of the agent's rules, so shadow mode does not turn it off.
		s.Decision, s.Mode, s.DenyStatus, s.Retryable = contracts.EffectDeny, contracts.ModeEnforce, contracts.StatusPolicyDenied, false
		s.Violations = append(s.Violations, contracts.Violation{Message: "the tool is not approved for this connector"})
		return s
	}
	if len(tooBig) > 0 {
		s.Decision, s.DenyStatus, s.RuleIDs = contracts.EffectDeny, contracts.StatusQuotaExceeded, tooBig
	}
	return s
}
