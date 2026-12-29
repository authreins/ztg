package contracts

import (
	"encoding/json"
	"time"
)

// AuditEvent records one decision about a tool call. RedactedArgs must already have
// secrets and personal data removed.
type AuditEvent struct {
	ID            AuditID         `json:"id"`
	TenantID      TenantID        `json:"tenant_id"`
	AgentID       AgentID         `json:"agent_id"`
	HumanSub      string          `json:"human_sub,omitempty"`
	Trigger       Trigger         `json:"trigger"`
	Connector     string          `json:"connector,omitempty"`
	Tool          string          `json:"tool"`
	ArgsSHA256    string          `json:"args_sha256"`
	RedactedArgs  json.RawMessage `json:"redacted_args,omitempty"`
	Decision      Effect          `json:"decision"`
	Mode          Mode            `json:"mode"`
	DenyStatus    DenyStatus      `json:"deny_status,omitempty"`
	RuleIDs       []string        `json:"rule_ids,omitempty"`
	PolicyVersion int64           `json:"policy_version"`
	OccurredAt    time.Time       `json:"occurred_at"`
	// Reservation is set if the call reserved quota, and says where that stands now.
	Reservation *Reservation `json:"reservation,omitempty"`
	// Approval is set if a person must approve the call, and says where that stands now.
	Approval *Approval `json:"approval,omitempty"`
	// DecidedBy is the console user who answered an approval or settled a call in doubt. Only
	// ztg-control sets it, never a runtime.
	DecidedBy UserID `json:"decided_by,omitzero"`
}

// Approval is a request to a person to approve one call. It holds that call's Reservation.
type Approval struct {
	ID        ApprovalID    `json:"id"`
	State     ApprovalState `json:"state"`
	ExpiresAt time.Time     `json:"expires_at"`
}

// Reservation is the budget that one call holds. Its agent, connector, tool and arguments
// are those of the event that carries it.
type Reservation struct {
	ID ReservationID `json:"id"`
	// AuditID is the event of the decision that reserved it.
	AuditID  AuditID          `json:"audit_id"`
	Write    bool             `json:"write"`
	State    ReservationState `json:"state"`
	Amount   *Cents           `json:"amount_cents,omitempty"`
	Currency string           `json:"currency,omitempty"`
	// Quotas maps "agent:<rule>" or "org:<rule>" to that quota's window in seconds.
	Quotas map[string]int64 `json:"quotas,omitempty"`
	// SentAt is when the call was last sent, and nil if it was not.
	SentAt *time.Time `json:"sent_at,omitempty"`
}
