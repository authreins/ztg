package engine

import (
	"errors"

	"github.com/authreins/ztg/pkg/contracts"
)

// The topics of outbox events, and what their payloads hold.
const (
	TopicPolicy      = "policy"      // contracts.SignedBundle
	TopicKillSwitch  = "killswitch"  // KillSwitch
	TopicReservation = "reservation" // Reconciliation
	TopicApproval    = "approval"    // Decision
)

// OutboxEvent is one change that ztg-control saved in Postgres and must bring to Redis.
type OutboxEvent struct {
	// ID grows with every change of a tenant, so it also orders kill-switch changes.
	ID       int64
	TenantID contracts.TenantID
	Topic    string
	Payload  []byte
}

// KillSwitch turns a tenant, an agent or one token off, or back on.
type KillSwitch struct {
	Target Target `json:"target"`
	On     bool   `json:"on"`
}

// SwitchChange is a kill-switch with the outbox ID of its last change, which orders changes.
type SwitchChange struct {
	KillSwitch
	Version int64
}

// Target is what a kill-switch stops. The zero value is invalid, so forgetting to set it
// never means the whole tenant.
type Target struct {
	Scope string            `json:"scope"`
	Agent contracts.AgentID `json:"agent_id,omitzero"`
	Token contracts.TokenID `json:"token_id,omitzero"`
}

const (
	scopeTenant = "tenant"
	scopeAgent  = "agent"
	scopeToken  = "token"
)

// TargetTenant stops every agent of the tenant.
func TargetTenant() Target { return Target{Scope: scopeTenant} }

func TargetAgent(id contracts.AgentID) Target { return Target{Scope: scopeAgent, Agent: id} }

// TargetToken stops one token of an agent. It can never be turned back on.
func TargetToken(agent contracts.AgentID, id contracts.TokenID) Target {
	return Target{Scope: scopeToken, Agent: agent, Token: id}
}

// Key names the target within its tenant: "tenant", "agent:<id>" or "token:<id>".
func (t Target) Key() (string, error) {
	switch {
	case t.Scope == scopeTenant && t.Agent.IsZero() && t.Token.IsZero():
		return scopeTenant, nil
	case t.Scope == scopeAgent && !t.Agent.IsZero() && t.Token.IsZero():
		return agentKey(t.Agent), nil
	case t.Scope == scopeToken && !t.Agent.IsZero() && !t.Token.IsZero():
		return tokenKey(t.Token), nil
	}
	return "", errors.New("kill-switch target is incomplete")
}

func agentKey(id contracts.AgentID) string { return "agent:" + id.String() }
func tokenKey(id contracts.TokenID) string { return "token:" + id.String() }

// Permanent is true if the switch cannot be turned back on.
func (t Target) Permanent() bool { return t.Scope == scopeToken }

// Reconciliation says how a call in doubt turned out.
type Reconciliation struct {
	ID    contracts.ReservationID    `json:"id"`
	State contracts.ReservationState `json:"state"`
}

// Decision is a person's answer to an approval.
type Decision struct {
	ID       contracts.ApprovalID `json:"id"`
	Approved bool                 `json:"approved"`
	// Permit is signed proof of the approval. It is empty if the call was denied.
	Permit []byte `json:"permit,omitempty"`
}
