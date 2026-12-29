package contracts

import "fmt"

// Effect is what a matching rule does. Lower values are stricter, so the strictest
// of several matches is their minimum, and the zero value denies.
type Effect uint8

const (
	EffectDeny Effect = iota
	EffectRequireApproval
	EffectAllow
)

var effectNames = []string{"DENY", "REQUIRE_APPROVAL", "ALLOW"}

func (e Effect) MarshalText() ([]byte, error)  { return enumText(effectNames, e) }
func (e *Effect) UnmarshalText(b []byte) error { return parseEnum(effectNames, e, b) }

// Mode is whether an agent's policy blocks calls or only records what it would do.
type Mode uint8

const (
	ModeEnforce Mode = iota
	ModeShadow
)

var modeNames = []string{"ENFORCE", "SHADOW"}

func (m Mode) MarshalText() ([]byte, error)  { return enumText(modeNames, m) }
func (m *Mode) UnmarshalText(b []byte) error { return parseEnum(modeNames, m, b) }

// QuotaScope is who shares a quota. The zero value is the stricter one: every agent
// in the tenant draws from the same bucket.
type QuotaScope uint8

const (
	QuotaScopeOrg QuotaScope = iota
	QuotaScopeAgent
)

var quotaScopeNames = []string{"org", "agent"}

func (s QuotaScope) MarshalText() ([]byte, error)  { return enumText(quotaScopeNames, s) }
func (s *QuotaScope) UnmarshalText(b []byte) error { return parseEnum(quotaScopeNames, s, b) }

// Category groups rules by what they control. The zero value is invalid.
type Category uint8

const (
	CategoryAccessSurface Category = iota + 1
	CategoryParameterGuard
	CategoryVelocityQuota
	CategoryHITLEscalation
	CategoryContextTaint
)

var categoryNames = []string{"", "access_surface", "parameter_guard", "velocity_quota", "hitl_escalation", "context_taint"}

func (c Category) MarshalText() ([]byte, error)  { return enumText(categoryNames, c) }
func (c *Category) UnmarshalText(b []byte) error { return parseEnum(categoryNames, c, b) }

// CallerMode is who stands behind an agent. The zero value is invalid.
type CallerMode uint8

const (
	CallerSingleOwner CallerMode = iota + 1
	CallerSharedBot
	CallerAutonomous
)

var callerModeNames = []string{"", "single_owner", "shared_bot", "autonomous"}

func (m CallerMode) MarshalText() ([]byte, error)  { return enumText(callerModeNames, m) }
func (m *CallerMode) UnmarshalText(b []byte) error { return parseEnum(callerModeNames, m, b) }

// Trigger is what started the agent, taken only from its signed token. The zero
// value is invalid.
type Trigger uint8

const (
	TriggerInteractive Trigger = iota + 1
	TriggerCron
	TriggerWebhook
)

var triggerNames = []string{"", "interactive", "cron", "webhook"}

func (t Trigger) MarshalText() ([]byte, error)  { return enumText(triggerNames, t) }
func (t *Trigger) UnmarshalText(b []byte) error { return parseEnum(triggerNames, t, b) }

// ConnectorKind is how ZTG talks to a connector's upstream. The zero value is invalid.
type ConnectorKind uint8

const (
	ConnectorMCP ConnectorKind = iota + 1
	ConnectorOpenAPI
)

var connectorKindNames = []string{"", "mcp", "openapi"}

func (k ConnectorKind) MarshalText() ([]byte, error)  { return enumText(connectorKindNames, k) }
func (k *ConnectorKind) UnmarshalText(b []byte) error { return parseEnum(connectorKindNames, k, b) }

// SecretProvider is where a connector's secret lives. The zero value is invalid.
type SecretProvider uint8

const (
	SecretAWS SecretProvider = iota + 1
	SecretLocalEnv
	SecretSandbox
)

var secretProviderNames = []string{"", "aws_secrets_manager", "local_env", "mock_sandbox"}

func (p SecretProvider) MarshalText() ([]byte, error)  { return enumText(secretProviderNames, p) }
func (p *SecretProvider) UnmarshalText(b []byte) error { return parseEnum(secretProviderNames, p, b) }

// ReservationState is how far a reserved call has got. The zero value is invalid.
type ReservationState uint8

const (
	// StateReserved means the call was not sent, or is running now.
	StateReserved ReservationState = iota + 1
	StateCommitted
	StateReleased
	// StateInDoubt means the call may or may not have happened.
	StateInDoubt
)

var reservationStateNames = []string{"", "RESERVED", "COMMITTED", "RELEASED", "IN_DOUBT"}

func (s ReservationState) MarshalText() ([]byte, error) { return enumText(reservationStateNames, s) }
func (s *ReservationState) UnmarshalText(b []byte) error {
	return parseEnum(reservationStateNames, s, b)
}

// ApprovalState is how far a request for approval has got. The zero value is invalid.
type ApprovalState uint8

const (
	ApprovalPending ApprovalState = iota + 1
	ApprovalApproved
	ApprovalDenied
	// ApprovalConsumed means the approved call was sent. One approval allows one call.
	ApprovalConsumed
	// ApprovalExpired means nobody answered in time, or a kill-switch ended the request.
	ApprovalExpired
)

var approvalStateNames = []string{"", "PENDING", "APPROVED", "DENIED", "CONSUMED", "EXPIRED"}

func (s ApprovalState) MarshalText() ([]byte, error)  { return enumText(approvalStateNames, s) }
func (s *ApprovalState) UnmarshalText(b []byte) error { return parseEnum(approvalStateNames, s, b) }

// Role is what a person may do in the console. Higher values may do more, and the zero
// value is invalid.
type Role uint8

const (
	RoleViewer Role = iota + 1
	RoleApprover
	RoleAdmin
)

var roleNames = []string{"", "viewer", "approver", "admin"}

func (r Role) MarshalText() ([]byte, error)  { return enumText(roleNames, r) }
func (r *Role) UnmarshalText(b []byte) error { return parseEnum(roleNames, r, b) }

// enumText and parseEnum treat an empty name as an invalid value.
func enumText[E ~uint8](names []string, e E) ([]byte, error) {
	if int(e) >= len(names) || names[e] == "" {
		return nil, fmt.Errorf("invalid %T value %d", e, uint8(e))
	}
	return []byte(names[e]), nil
}

func parseEnum[E ~uint8](names []string, dst *E, text []byte) error {
	for i, name := range names {
		if name != "" && name == string(text) {
			*dst = E(i)
			return nil
		}
	}
	return fmt.Errorf("invalid %T value %q", *dst, text)
}
