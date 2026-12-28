package contracts

// DenyStatus tells an agent why its call was stopped.
type DenyStatus string

const (
	StatusPolicyDenied  DenyStatus = "POLICY_DENIED"
	StatusRuleEvalError DenyStatus = "RULE_EVAL_ERROR"
)

// GracefulDenyPayload is the structured body of a denied tool call.
type GracefulDenyPayload struct {
	Status                    DenyStatus  `json:"status"`
	AuditID                   AuditID     `json:"audit_id"`
	RetryableWithModification bool        `json:"retryable_with_modification"`
	Violations                []Violation `json:"violations"`
}

// Violation names one reason for a denial. Agents see Message, so it must not expose
// secrets or CEL internals.
type Violation struct {
	RuleID  string `json:"rule_id,omitempty"`
	Field   string `json:"field,omitempty"`
	Message string `json:"message"`
}
