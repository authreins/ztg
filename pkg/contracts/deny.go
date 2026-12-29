package contracts

import "time"

// DenyStatus tells an agent why its call was stopped.
type DenyStatus string

const (
	StatusPolicyDenied  DenyStatus = "POLICY_DENIED"
	StatusRuleEvalError DenyStatus = "RULE_EVAL_ERROR"
	// StatusPolicyUnavailable means the runtime has no policy that is still valid.
	StatusPolicyUnavailable DenyStatus = "POLICY_UNAVAILABLE"
	StatusAgentRevoked      DenyStatus = "AGENT_REVOKED"
	StatusQuotaExceeded     DenyStatus = "QUOTA_EXCEEDED"

	// StatusPendingApproval is not final: the same call may be made again later.
	StatusPendingApproval DenyStatus = "PENDING_APPROVAL"
	StatusApprovalDenied  DenyStatus = "APPROVAL_DENIED"
	StatusApprovalExpired DenyStatus = "APPROVAL_EXPIRED"

	// StatusInDoubtConflict means an identical call may already have happened.
	StatusInDoubtConflict DenyStatus = "IN_DOUBT_CONFLICT"
	StatusCallInProgress  DenyStatus = "CALL_IN_PROGRESS"

	StatusCoordUnavailable   DenyStatus = "COORD_UNAVAILABLE"
	StatusCoordUninitialized DenyStatus = "COORD_UNINITIALIZED"
	StatusAuditUnavailable   DenyStatus = "AUDIT_UNAVAILABLE"

	// StatusUpstreamUnavailable and StatusSecretUnavailable mean that nothing has happened
	// upstream: the call never got there, or it was a read without a usable answer.
	StatusUpstreamUnavailable DenyStatus = "UPSTREAM_UNAVAILABLE"
	StatusSecretUnavailable   DenyStatus = "SECRET_UNAVAILABLE"
	// StatusOutcomeUnknown means the call was sent, but nobody knows whether it happened.
	StatusOutcomeUnknown DenyStatus = "OUTCOME_UNKNOWN"
	// StatusInvalidArguments and StatusTooManyCalls stop a call before the policy sees it, so
	// they come without an audit ID.
	StatusInvalidArguments DenyStatus = "INVALID_ARGUMENTS"
	StatusTooManyCalls     DenyStatus = "TOO_MANY_CALLS"

	StatusCanceled      DenyStatus = "CANCELED"
	StatusInternalError DenyStatus = "INTERNAL_ERROR"
)

// GracefulDenyPayload is the structured body of a denied tool call.
type GracefulDenyPayload struct {
	Status                    DenyStatus  `json:"status"`
	AuditID                   AuditID     `json:"audit_id,omitzero"`
	RetryableWithModification bool        `json:"retryable_with_modification"`
	Violations                []Violation `json:"violations"`

	// ReservationID and AuditID are those of the earlier call if the status is
	// IN_DOUBT_CONFLICT or CALL_IN_PROGRESS.
	ReservationID ReservationID `json:"reservation_id,omitzero"`
	ApprovalID    ApprovalID    `json:"approval_id,omitzero"`
	ExpiresAt     time.Time     `json:"expires_at,omitzero"`
	RetryAfter    int64         `json:"retry_after_seconds,omitempty"`
}

// Violation names one reason for a denial. Agents see Message, so it must not expose
// secrets or CEL internals.
type Violation struct {
	RuleID  string `json:"rule_id,omitempty"`
	Field   string `json:"field,omitempty"`
	Message string `json:"message"`
}
