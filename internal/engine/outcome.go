package engine

import "github.com/authreins/ztg/pkg/contracts"

// Outcome is how a call ended upstream. The zero value is OutcomeUnknown, so anything not
// proven otherwise is in doubt.
type Outcome uint8

const (
	// OutcomeUnknown means the call may or may not have happened.
	OutcomeUnknown Outcome = iota
	// OutcomeDone means the upstream confirmed the call.
	OutcomeDone
	// OutcomeRejected means the upstream refused the call before doing anything.
	OutcomeRejected
	// OutcomeNotSent means the call never reached the upstream, such as after a failed
	// secret lookup, DNS query or connection attempt.
	OutcomeNotSent
)

func (o Outcome) state() contracts.ReservationState {
	switch o {
	case OutcomeDone:
		return contracts.StateCommitted
	case OutcomeRejected, OutcomeNotSent:
		return contracts.StateReleased
	}
	return contracts.StateInDoubt
}

// HTTPOutcome classifies a complete HTTP response. A connection that broke before one is
// OutcomeUnknown. For MCP, a 2xx says nothing about the tool: use RPCOutcome.
func HTTPOutcome(status int) Outcome {
	switch {
	case status >= 200 && status < 300:
		return OutcomeDone
	case status == 400, status == 401, status == 403, status == 404, status == 422, status == 429:
		return OutcomeRejected
	}
	return OutcomeUnknown
}

// RPCOutcome classifies an MCP response that arrived with HTTP 2xx. code is the JSON-RPC
// error code, or 0 if there was a result. isError is the tool result's own flag.
func RPCOutcome(code int64, isError bool) Outcome {
	switch code {
	case 0:
		if !isError {
			return OutcomeDone
		}
	case -32600, -32601, -32602: // invalid request, unknown method, invalid parameters
		return OutcomeRejected
	}
	return OutcomeUnknown
}
