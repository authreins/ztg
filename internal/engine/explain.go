package engine

import (
	"context"
	"errors"

	"github.com/authreins/ztg/internal/auth"
	"github.com/authreins/ztg/internal/policy"
	"github.com/authreins/ztg/pkg/contracts"
)

func (e *ConflictError) status() contracts.DenyStatus {
	if e.Running {
		return contracts.StatusCallInProgress
	}
	return contracts.StatusInDoubtConflict
}

// explain turns the reason why a call was stopped into the answer for the agent. An error
// it does not know becomes INTERNAL_ERROR, whose details stay in the log.
func explain(err error) *contracts.GracefulDenyPayload {
	if e, ok := errors.AsType[denyError](err); ok {
		return &contracts.GracefulDenyPayload{Status: e.Status, RetryableWithModification: e.Retryable, Violations: e.Violations}
	}
	if e, ok := errors.AsType[*QuotaError](err); ok {
		p := &contracts.GracefulDenyPayload{Status: contracts.StatusQuotaExceeded}
		for _, id := range e.RuleIDs {
			p.Violations = append(p.Violations, contracts.Violation{RuleID: id, Message: "this limit has no room left for the call; wait or ask an operator"})
		}
		return p
	}
	if e, ok := errors.AsType[*ConflictError](err); ok {
		msg := "an identical call may already have happened; do not repeat it until an operator has checked"
		if e.Running {
			msg = "an identical call is still running; wait for its result"
		}
		p := answer(e.status(), msg)
		p.ReservationID = e.Earlier
		return p
	}
	if e, ok := errors.AsType[*DeniedError](err); ok {
		p := answer(contracts.StatusApprovalDenied, "a person has denied this call")
		p.ApprovalID, p.ExpiresAt = e.Approval.ID, e.Approval.ExpiresAt
		return p
	}
	if e, ok := errors.AsType[approvalError](err); ok {
		if e.State != contracts.ApprovalPending {
			p := answer(contracts.StatusApprovalExpired, "nobody approved this call in time; make it again to ask once more")
			p.ApprovalID = e.ID
			return p
		}
		p := answer(contracts.StatusPendingApproval, "a person must approve this call; make the same call again later to pick up the answer")
		p.ApprovalID, p.ExpiresAt, p.RetryAfter = e.ID, e.ExpiresAt, int64(retryAfter.Seconds())
		return p
	}
	for _, known := range []struct {
		err    error
		status contracts.DenyStatus
		msg    string
	}{
		{ErrRevoked, contracts.StatusAgentRevoked, "this agent has been switched off"},
		{policy.ErrNoBundle, contracts.StatusPolicyUnavailable, "no policy is available; try again later"},
		{policy.ErrLeaseExpired, contracts.StatusPolicyUnavailable, "the policy is out of date; try again later"},
		{ErrNotReserved, contracts.StatusCallInProgress, "this call was already sent, or it waited too long"},
		{ErrNotApproved, contracts.StatusApprovalExpired, "the approval for this call is no longer valid"},
		{auth.ErrInvalidPermit, contracts.StatusApprovalExpired, "the approval for this call is not valid"},
		{ErrCoordUninitialized, contracts.StatusCoordUninitialized, "limits are being restored; try again later"},
		{ErrCoordUnavailable, contracts.StatusCoordUnavailable, "limits cannot be checked right now; try again later"},
		{ErrAuditUnavailable, contracts.StatusAuditUnavailable, "the call cannot be recorded right now; try again later"},
		{ErrUpstreamUnavailable, contracts.StatusUpstreamUnavailable, "the connector's server cannot be reached; try again later"},
		{ErrSecretUnavailable, contracts.StatusSecretUnavailable, "the connector's key cannot be fetched; an operator must check it"},
		{context.Canceled, contracts.StatusCanceled, "the agent stopped waiting"},
		{context.DeadlineExceeded, contracts.StatusCanceled, "the agent stopped waiting"},
	} {
		if errors.Is(err, known.err) {
			return answer(known.status, known.msg)
		}
	}
	return answer(contracts.StatusInternalError, "the call could not be checked")
}

func answer(status contracts.DenyStatus, msg string) *contracts.GracefulDenyPayload {
	return &contracts.GracefulDenyPayload{Status: status, Violations: []contracts.Violation{{Message: msg}}}
}
