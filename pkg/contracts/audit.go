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
	Tool          string          `json:"tool"`
	ArgsSHA256    string          `json:"args_sha256"`
	RedactedArgs  json.RawMessage `json:"redacted_args,omitempty"`
	Decision      Effect          `json:"decision"`
	Mode          Mode            `json:"mode"`
	DenyStatus    DenyStatus      `json:"deny_status,omitempty"`
	RuleIDs       []string        `json:"rule_ids,omitempty"`
	PolicyVersion int64           `json:"policy_version"`
	OccurredAt    time.Time       `json:"occurred_at"`
}
