package engine

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/authreins/ztg/pkg/contracts"
)

var (
	// ErrCoordUnavailable means Redis did not answer, so it is unknown whether the
	// operation took effect.
	ErrCoordUnavailable = errors.New("coordination store is unavailable")
	// ErrCoordUninitialized means Redis lost this tenant's data and ztg-control has not
	// restored it yet.
	ErrCoordUninitialized = errors.New("coordination store is not initialized for this tenant")
	// ErrRevoked means the tenant, the agent or its token was switched off.
	ErrRevoked = errors.New("agent is revoked")
	// ErrNotApproved means a person must approve the call first.
	ErrNotApproved = errors.New("call is not approved")
	// ErrNotReserved means the reservation is unknown, settled, expired or already sent,
	// so the call must not be sent.
	ErrNotReserved = errors.New("reservation does not allow this")
)

// QuotaError lists the quotas that have no room for a call.
type QuotaError struct{ RuleIDs []string }

func (e *QuotaError) Error() string { return "quota exceeded: " + strings.Join(e.RuleIDs, ", ") }

// ConflictError stops a write that may repeat an identical one.
type ConflictError struct {
	// Earlier and AuditID identify the first call.
	Earlier contracts.ReservationID
	AuditID contracts.AuditID
	// Running is true while the first call is being sent, and false when its outcome is
	// in doubt.
	Running bool
}

func (e *ConflictError) Error() string {
	if e.Running {
		return fmt.Sprintf("an identical call is still running as reservation %s", e.Earlier)
	}
	return fmt.Sprintf("the outcome of an identical call is in doubt, reservation %s", e.Earlier)
}

// DeniedError means a person has refused an identical call, and the request for it has not
// expired yet.
type DeniedError struct{ Approval contracts.Approval }

func (e *DeniedError) Error() string { return fmt.Sprintf("approval %s was denied", e.Approval.ID) }

// ReserveRequest sets budget aside for one call.
type ReserveRequest struct {
	ID      contracts.ReservationID
	AuditID contracts.AuditID
	Tenant  contracts.TenantID
	Agent   contracts.AgentID
	Token   contracts.TokenID

	Connector  string
	Tool       string
	ArgsSHA256 string
	// Write is true for anything that is not surely a read.
	Write bool
	// RetrySafe comes from the Connector Profile.
	RetrySafe bool

	// Quotas are the ones that apply to this call. Amount is required if any of them
	// caps money.
	Quotas []contracts.Quota
	Amount *contracts.Cents
	// Hold is how long the budget waits for the call to be sent, such as for approval.
	Hold time.Duration
	// Approval is set if a person must approve the call first. The call then cannot be
	// sent without it.
	Approval contracts.ApprovalID
}

// Reserved is a call that may go ahead.
type Reserved struct {
	// ID differs from the requested one when Retry is set: the call is then a safe
	// repeat of an earlier one and must use that one's idempotency key.
	ID    contracts.ReservationID
	Retry bool
	// AuditID is the event of the call that first reserved it.
	AuditID contracts.AuditID
	// Approval is set if the call waits for a person. An identical call that already
	// waits is joined, so ID and Approval.ID may be those of the earlier one.
	Approval *contracts.Approval
}

// SendRequest marks a reserved call as sent, right before it goes out.
type SendRequest struct {
	ID     contracts.ReservationID
	Tenant contracts.TenantID
	Agent  contracts.AgentID
	Token  contracts.TokenID
	// Timeout is how long the call may run before its outcome counts as in doubt.
	Timeout time.Duration
}

// PastCall is a sent call that Redis must know about again after it lost its data.
type PastCall struct {
	ID         contracts.ReservationID
	AuditID    contracts.AuditID
	Agent      contracts.AgentID
	Connector  string
	Tool       string
	ArgsSHA256 string
	Write      bool
	Amount     *contracts.Cents
	// Quotas are the ones it counts against, as in contracts.Reservation.
	Quotas map[string]int64
	// State is StateCommitted or StateInDoubt.
	State  contracts.ReservationState
	SentAt time.Time
}

// IdempotencyKey is the key that the vendor sees for a reservation.
func IdempotencyKey(id contracts.ReservationID) string { return "ztg_res_" + id.String() }
