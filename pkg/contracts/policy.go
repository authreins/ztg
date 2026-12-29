package contracts

import "time"

// PolicyBundle is one tenant's compiled policy, as sent to the runtime plane.
type PolicyBundle struct {
	TenantID TenantID `json:"tenant_id"`
	// TenantSlug is the tenant's name in the URLs that agents call.
	TenantSlug string `json:"tenant_slug"`
	Version    int64  `json:"version"`
	// PolicySHA256 identifies the policy itself, without the lease times. Renewing a
	// lease copies it unchanged.
	PolicySHA256   string        `json:"policy_sha256"`
	IssuedAt       time.Time     `json:"issued_at"`
	LeaseExpiresAt time.Time     `json:"lease_expires_at"`
	Agents         []AgentPolicy `json:"agents"`
	Connectors     []Connector   `json:"connectors,omitempty"`
}

// Connector is an upstream that agents can reach through ZTG.
type Connector struct {
	Slug    string        `json:"slug"`
	Kind    ConnectorKind `json:"kind"`
	BaseURL string        `json:"base_url"`
	Secret  SecretRef     `json:"secret"`
	// Profile is the Connector Profile as YAML. Without one, every tool is an untrusted
	// write that nothing else is known about.
	Profile string `json:"profile_yaml,omitempty"`
	// Tools are the approved ones, by name. Every other tool is quarantined.
	Tools []ApprovedTool `json:"tools"`
}

// ApprovedTool may be used only while its definition has this hash.
type ApprovedTool struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}

// SignedBundle carries the exact bundle bytes that were signed, so verifying never
// depends on re-encoding the JSON.
type SignedBundle struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}

// AgentPolicy is everything that applies to one agent: Org Guardrails, its Policy
// Packs and its own overrides, already merged.
type AgentPolicy struct {
	AgentID    AgentID    `json:"agent_id"`
	Slug       string     `json:"slug"`
	CallerMode CallerMode `json:"caller_mode"`
	Mode       Mode       `json:"mode"`
	Rules      []Rule     `json:"rules"`
	Quotas     []Quota    `json:"quotas"`
}

// Match selects the calls that a rule or quota applies to.
type Match struct {
	// Connector limits the match to one connector. Empty means any.
	Connector string `json:"connector,omitempty"`
	// Tools lists exact tool names, or "*" for every tool. It must not be empty.
	Tools []string `json:"tools"`
	// Groups limits the match to callers in any of these groups. Empty means everyone.
	Groups []string `json:"groups,omitempty"`
	// When is a CEL condition, evaluated only after Tools and Groups match. Empty
	// means always.
	When string `json:"when,omitempty"`
}

type Rule struct {
	ID       string   `json:"id"`
	Category Category `json:"category"`
	Effect   Effect   `json:"effect"`
	// Grants marks a pack rule, which can make a tool usable. An approval rule
	// without it comes from a guardrail or override and only tightens access.
	Grants bool `json:"grants,omitempty"`
	Match
	Reason string `json:"reason,omitempty"`
}

// Quota is a rolling cap. A nil cap is not enforced; a zero cap blocks every call.
type Quota struct {
	ID            string     `json:"id"`
	Scope         QuotaScope `json:"scope"`
	WindowSeconds int64      `json:"window_seconds"`
	MaxCalls      *int64     `json:"max_calls,omitempty"`
	MaxCents      *Cents     `json:"max_cents,omitempty"`
	// Currency is the only one MaxCents accepts. Calls in any other are denied.
	Currency string `json:"currency,omitempty"`
	Match
}
