package policy

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/authreins/ztg/pkg/contracts"
)

// Summary is an agent's Effective Surface in plain English. Blocked wins over
// NeedsApproval, which wins over Allowed, and anything not listed is denied.
type Summary struct {
	Mode          contracts.Mode `json:"mode"`
	Allowed       []string       `json:"allowed"`
	NeedsApproval []string       `json:"needs_approval"`
	Blocked       []string       `json:"blocked"`
	Limits        []string       `json:"limits"`
}

// Summarize renders the compiled rules of one agent, in policy order.
func (c *Compiled) Summarize(agent contracts.AgentID) (Summary, bool) {
	a := c.agents[agent]
	if a == nil {
		return Summary{}, false
	}
	s := Summary{Mode: a.mode}
	for _, r := range a.rules {
		// Leave out tools that a stricter rule always overrides, and approval rules
		// for tools that no pack grants.
		tools := slices.DeleteFunc(slices.Clone(r.Tools), func(tool string) bool {
			return a.alwaysStricter(r, tool) || !r.Grants && r.Effect != contracts.EffectDeny && !a.grants(r.Connector, tool)
		})
		if len(tools) == 0 {
			continue
		}
		line := describeMatch(r.Match, tools, r.when, a.currency(r, tools))
		switch r.Effect {
		case contracts.EffectDeny:
			s.Blocked = append(s.Blocked, line)
		case contracts.EffectRequireApproval:
			s.NeedsApproval = append(s.NeedsApproval, line)
		case contracts.EffectAllow:
			s.Allowed = append(s.Allowed, line)
		}
	}
	for _, q := range a.quotas {
		var caps []string
		if q.MaxCalls != nil {
			caps = append(caps, plural(*q.MaxCalls, "call"))
		}
		if q.MaxCents != nil {
			caps = append(caps, money(*q.MaxCents, q.Currency))
		}
		line := fmt.Sprintf("%s: at most %s every %s", describeMatch(q.Match, q.Tools, q.when, q.Currency), strings.Join(caps, " and "), window(q.WindowSeconds))
		if q.Scope == contracts.QuotaScopeOrg {
			line += ", shared by all agents"
		}
		s.Limits = append(s.Limits, line)
	}
	return s, true
}

// alwaysStricter reports whether an unconditional rule for everyone overrides r on tool.
func (a *agentPolicy) alwaysStricter(r rule, tool string) bool {
	return slices.ContainsFunc(a.rules, func(o rule) bool {
		return o.Effect < r.Effect && o.when == nil && len(o.Groups) == 0 &&
			(o.Connector == "" || o.Connector == r.Connector) &&
			(slices.Contains(o.Tools, "*") || slices.Contains(o.Tools, tool))
	})
}

// grants reports whether a pack could allow tool on connector, where an empty
// connector means any and "*" means any tool.
func (a *agentPolicy) grants(connector, tool string) bool {
	return slices.ContainsFunc(a.rules, func(r rule) bool {
		return r.Grants && (connector == "" || r.Connector == connector) &&
			(tool == "*" || slices.Contains(r.Tools, "*") || slices.Contains(r.Tools, tool))
	})
}

// currency returns the only currency in which the calls of a rule can be made, or "" if no
// money cap settles that. A call in any other currency than its cap's is denied.
func (a *agentPolicy) currency(r rule, tools []string) string {
	currency := ""
	for _, tool := range tools {
		i := slices.IndexFunc(a.quotas, func(q quota) bool {
			return q.MaxCents != nil && len(q.Groups) == 0 && (q.Connector == "" || q.Connector == r.Connector) &&
				(slices.Contains(q.Tools, "*") || slices.Contains(q.Tools, tool)) && (q.when == nil || r.when.requires(q.when))
		})
		if i < 0 || currency != "" && currency != a.quotas[i].Currency {
			return ""
		}
		currency = a.quotas[i].Currency
	}
	return currency
}

func describeMatch(m contracts.Match, tools []string, when *condition, currency string) string {
	what := strings.Join(tools, ", ")
	if slices.Contains(tools, "*") {
		what = "every tool"
	}
	where := m.Connector
	if where == "" {
		where = "any connector"
	}
	line := what + " on " + where
	if len(m.Groups) > 0 {
		line += ", for callers in " + strings.Join(m.Groups, " or ")
	}
	if when != nil {
		line += ", " + when.describe(currency)
	}
	return line
}

func window(seconds int64) string {
	switch {
	case seconds%3600 == 0:
		return plural(seconds/3600, "hour")
	case seconds%60 == 0:
		return plural(seconds/60, "minute")
	}
	return plural(seconds, "second")
}

func plural(n int64, unit string) string {
	if n != 1 {
		unit += "s"
	}
	return strconv.FormatInt(n, 10) + " " + unit
}

// money writes an amount in its currency's usual form, following ISO 4217. Dollars get their
// sign: "$50.00", but "50.00 EUR".
func money(c contracts.Cents, currency string) string {
	digits := 2
	switch currency {
	case "BIF", "CLP", "DJF", "GNF", "ISK", "JPY", "KMF", "KRW", "PYG", "RWF", "UGX", "UYI", "VND", "VUV", "XAF", "XOF", "XPF":
		digits = 0
	case "BHD", "IQD", "JOD", "KWD", "LYD", "OMR", "TND":
		digits = 3
	}
	s := fmt.Sprintf("%0*d", digits+1, int64(c))
	whole, fraction := s[:len(s)-digits], s[len(s)-digits:]
	for i := len(whole) - 3; i > 0; i -= 3 {
		whole = whole[:i] + "," + whole[i:]
	}
	if digits > 0 {
		whole += "." + fraction
	}
	if currency == "USD" {
		return "$" + whole
	}
	return whole + " " + currency
}
