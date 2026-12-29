package policy

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"cel.dev/cel-go/cel"

	"github.com/authreins/ztg/pkg/contracts"
)

// Source is everything that makes up one version of a tenant's policy.
type Source struct {
	TenantID   contracts.TenantID
	TenantSlug string
	Version    int64
	IssuedAt   time.Time
	Lease      time.Duration
	Guardrails *Document
	Agents     []AgentSource
	Connectors []contracts.Connector
}

type AgentSource struct {
	ID         contracts.AgentID
	Slug       string
	CallerMode contracts.CallerMode
	Mode       contracts.Mode
	Packs      []*Document
	Overrides  *Document
}

// Build merges guardrails, packs and overrides into one bundle, and rejects a policy
// that the runtime could not load.
func Build(src Source) (contracts.PolicyBundle, error) {
	b := contracts.PolicyBundle{
		TenantID:       src.TenantID,
		TenantSlug:     src.TenantSlug,
		Version:        src.Version,
		IssuedAt:       src.IssuedAt,
		LeaseExpiresAt: src.IssuedAt.Add(src.Lease),
		Connectors:     src.Connectors,
	}
	for _, a := range src.Agents {
		p := contracts.AgentPolicy{AgentID: a.ID, Slug: a.Slug, CallerMode: a.CallerMode, Mode: a.Mode}
		merge(&p, orgPrefix, src.Guardrails, false, contracts.QuotaScopeOrg)
		for _, pack := range a.Packs {
			merge(&p, pack.Name, pack, true, contracts.QuotaScopeAgent)
		}
		merge(&p, agentPrefix, a.Overrides, false, contracts.QuotaScopeAgent)
		b.Agents = append(b.Agents, p)
	}
	return seal(b)
}

// Reissue makes a new version out of an older one, for a rollback. It takes the connectors
// from the active one, because an address, a secret or an approved tool from back then may since
// have turned out to be unsafe. The tenant's slug may be missing in an old version.
func Reissue(b, active contracts.PolicyBundle, version int64, issuedAt time.Time, lease time.Duration) (contracts.PolicyBundle, error) {
	b.TenantSlug, b.Connectors = active.TenantSlug, active.Connectors
	b.Version, b.IssuedAt, b.LeaseExpiresAt = version, issuedAt, issuedAt.Add(lease)
	return seal(b)
}

// Unchanged reports whether two versions hold the same policy.
func Unchanged(a, b contracts.PolicyBundle) bool {
	a.Version = b.Version
	sum, err := policySHA256(a)
	return err == nil && sum == b.PolicySHA256
}

func seal(b contracts.PolicyBundle) (contracts.PolicyBundle, error) {
	var err error
	if b.PolicySHA256, err = policySHA256(b); err != nil {
		return contracts.PolicyBundle{}, err
	}
	if _, err := Compile(b); err != nil {
		return contracts.PolicyBundle{}, err
	}
	return b, nil
}

func merge(p *contracts.AgentPolicy, prefix string, d *Document, isPack bool, scope contracts.QuotaScope) {
	if d == nil {
		return
	}
	for _, r := range d.Rules {
		p.Rules = append(p.Rules, contracts.Rule{
			ID:       prefix + "/" + r.ID,
			Category: r.Category,
			Effect:   *r.Effect,
			Grants:   isPack && *r.Effect != contracts.EffectDeny,
			Match:    contracts.Match(r.MatchSpec),
			Reason:   r.Reason,
		})
	}
	for _, q := range d.Quotas {
		p.Quotas = append(p.Quotas, contracts.Quota{
			ID:            prefix + "/" + q.ID,
			Scope:         scope,
			WindowSeconds: int64(q.Window / time.Second),
			MaxCalls:      (*int64)(q.MaxCalls),
			MaxCents:      (*contracts.Cents)(q.MaxCents),
			Currency:      q.Currency,
			Match:         contracts.Match(q.MatchSpec),
		})
	}
}

// Compiled is a bundle that is ready to evaluate. It is immutable and safe for
// concurrent use.
type Compiled struct {
	tenant         contracts.TenantID
	tenantSlug     string
	version        int64
	policySHA256   string
	leaseExpiresAt time.Time
	agents         map[contracts.AgentID]*agentPolicy
	agentIDs       map[string]contracts.AgentID
	connectors     map[string]*Connector
}

// Connector is an upstream that is ready for calls. A nil one is unknown and approves nothing.
type Connector struct {
	contracts.Connector
	// Tenant is whose secret it uses.
	Tenant contracts.TenantID
	// Profile is nil if the connector has none.
	Profile  *Profile
	approved map[string]string
}

// Operation returns what the connector's profile says about a tool. A tool of an unknown
// connector (nil) is an untrusted write.
func (c *Connector) Operation(tool string) Operation {
	if c == nil {
		return (*Profile)(nil).Operation(tool)
	}
	return c.Profile.Operation(tool)
}

// ApprovedSHA256 returns the hash that a tool's definition must have, or "" if the tool is
// quarantined.
func (c *Connector) ApprovedSHA256(tool string) string {
	if c == nil {
		return ""
	}
	return c.approved[tool]
}

type agentPolicy struct {
	callerMode contracts.CallerMode
	mode       contracts.Mode
	rules      []rule
	quotas     []quota
}

type rule struct {
	contracts.Rule
	when *condition
}

type quota struct {
	contracts.Quota
	when *condition
}

// Compile checks a bundle and compiles its conditions. Any invalid part fails the
// whole bundle, so a broken deny rule is never skipped.
func Compile(b contracts.PolicyBundle) (*Compiled, error) {
	if b.TenantSlug == "" {
		return nil, ErrOldBundle
	}
	if b.TenantID.IsZero() || !slugPattern.MatchString(b.TenantSlug) || b.Version <= 0 || b.PolicySHA256 == "" || !b.LeaseExpiresAt.After(b.IssuedAt) {
		return nil, errors.New("a bundle needs a tenant and its slug, a positive version, a policy hash and a lease")
	}
	env, err := newEnv()
	if err != nil {
		return nil, err
	}
	c := &Compiled{
		tenant: b.TenantID, tenantSlug: b.TenantSlug, version: b.Version, policySHA256: b.PolicySHA256, leaseExpiresAt: b.LeaseExpiresAt,
		agents: map[contracts.AgentID]*agentPolicy{}, agentIDs: map[string]contracts.AgentID{},
	}
	conditions := map[string]*condition{} // guardrails repeat in every agent
	for _, a := range b.Agents {
		if a.AgentID.IsZero() || c.agents[a.AgentID] != nil {
			return nil, fmt.Errorf("agent %q: missing or duplicate ID", a.Slug)
		}
		if !slugPattern.MatchString(a.Slug) || !c.agentIDs[a.Slug].IsZero() {
			return nil, fmt.Errorf("agent %s: invalid or duplicate slug %q", a.AgentID, a.Slug)
		}
		if a.CallerMode == 0 {
			return nil, fmt.Errorf("agent %q: caller mode is required", a.Slug)
		}
		c.agentIDs[a.Slug] = a.AgentID
		if c.agents[a.AgentID], err = compileAgent(env, a, conditions); err != nil {
			return nil, fmt.Errorf("agent %q: %w", a.Slug, err)
		}
	}
	if c.connectors, err = compileConnectors(b.TenantID, b.Connectors); err != nil {
		return nil, err
	}
	return c, nil
}

func compileConnectors(tenant contracts.TenantID, all []contracts.Connector) (map[string]*Connector, error) {
	compiled := map[string]*Connector{}
	for _, in := range all {
		if !slugPattern.MatchString(in.Slug) || compiled[in.Slug] != nil {
			return nil, fmt.Errorf("invalid or duplicate connector %q", in.Slug)
		}
		if in.Kind == 0 || in.BaseURL == "" || in.Secret.Provider == 0 {
			return nil, fmt.Errorf("connector %q: a kind, an address and a secret are required", in.Slug)
		}
		c := &Connector{Connector: in, Tenant: tenant, approved: map[string]string{}}
		if in.Profile != "" {
			var err error
			if c.Profile, err = ParseProfile([]byte(in.Profile)); err != nil {
				return nil, fmt.Errorf("profile of connector %q: %w", in.Slug, err)
			}
			if c.Profile.Kind != in.Kind {
				return nil, fmt.Errorf("connector %q and its profile are not of the same kind", in.Slug)
			}
		}
		for _, t := range in.Tools {
			if t.Name == "" || t.SHA256 == "" || c.approved[t.Name] != "" {
				return nil, fmt.Errorf("connector %q: incomplete or duplicate tool %q", in.Slug, t.Name)
			}
			c.approved[t.Name] = t.SHA256
		}
		compiled[in.Slug] = c
	}
	return compiled, nil
}

func compileAgent(env *cel.Env, a contracts.AgentPolicy, conditions map[string]*condition) (*agentPolicy, error) {
	seen := map[string]bool{}
	compile := func(id string, m contracts.Match) (*condition, error) {
		if id == "" || seen[id] {
			return nil, fmt.Errorf("missing or duplicate rule ID %q", id)
		}
		seen[id] = true
		if len(m.Tools) == 0 {
			return nil, fmt.Errorf("%s: no tools", id)
		}
		if m.When == "" {
			return nil, nil
		}
		if cached := conditions[m.When]; cached != nil {
			return cached, nil
		}
		cond, err := compileCondition(env, m.When)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", id, err)
		}
		conditions[m.When] = cond
		return cond, nil
	}

	p := &agentPolicy{callerMode: a.CallerMode, mode: a.Mode}
	for _, r := range a.Rules {
		cond, err := compile(r.ID, r.Match)
		if err != nil {
			return nil, err
		}
		p.rules = append(p.rules, rule{r, cond})
	}
	for _, q := range a.Quotas {
		cond, err := compile(q.ID, q.Match)
		if err != nil {
			return nil, err
		}
		if q.WindowSeconds <= 0 || (q.MaxCalls == nil && q.MaxCents == nil) || (q.MaxCents != nil && q.Currency == "") {
			return nil, fmt.Errorf("%s: a quota needs a window, a cap, and a currency for money", q.ID)
		}
		p.quotas = append(p.quotas, quota{q, cond})
	}
	return p, nil
}

func (c *Compiled) Version() int64 { return c.version }

// Agent finds the agent that a URL names. It returns the zero ID unless both the tenant and
// the agent are this policy's.
func (c *Compiled) Agent(tenantSlug, agentSlug string) contracts.AgentID {
	if tenantSlug != c.tenantSlug {
		return contracts.AgentID{}
	}
	return c.agentIDs[agentSlug]
}

// Connectors returns all connectors in the order of their slugs.
func (c *Compiled) Connectors() []*Connector {
	var all []*Connector
	for _, slug := range slices.Sorted(maps.Keys(c.connectors)) {
		all = append(all, c.connectors[slug])
	}
	return all
}

// Connector returns nil if the policy does not know the connector.
func (c *Compiled) Connector(slug string) *Connector { return c.connectors[slug] }

// CallerMode returns who stands behind an agent, or zero if the policy does not know it.
func (c *Compiled) CallerMode(agent contracts.AgentID) contracts.CallerMode {
	if a := c.agents[agent]; a != nil {
		return a.callerMode
	}
	return 0
}

func matches(m contracts.Match, connector, tool string, groups []string) bool {
	return (m.Connector == "" || m.Connector == connector) &&
		(slices.Contains(m.Tools, "*") || slices.Contains(m.Tools, tool)) &&
		(len(m.Groups) == 0 || slices.ContainsFunc(m.Groups, func(g string) bool { return slices.Contains(groups, g) }))
}
