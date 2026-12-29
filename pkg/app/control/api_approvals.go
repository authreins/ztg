package control

import (
	"context"
	"encoding/json"
	"time"

	"github.com/authreins/ztg/internal/engine"
	"github.com/authreins/ztg/internal/store/postgres"
	"github.com/authreins/ztg/pkg/contracts"
)

// callView is what a person needs to know about a call to decide about it.
type callView struct {
	Agent         string            `json:"agent"`
	Connector     string            `json:"connector"`
	Tool          string            `json:"tool"`
	Args          json.RawMessage   `json:"redacted_args,omitempty"`
	Write         bool              `json:"write"`
	Amount        *contracts.Cents  `json:"amount_cents,omitempty"`
	Currency      string            `json:"currency,omitempty"`
	Human         string            `json:"human,omitempty"`
	Trigger       contracts.Trigger `json:"trigger"`
	RuleIDs       []string          `json:"rule_ids"`
	PolicyVersion int64             `json:"policy_version"`
}

func viewCall(agent string, e contracts.AuditEvent) callView {
	v := callView{
		Agent: agent, Connector: e.Connector, Tool: e.Tool, Args: e.RedactedArgs, Human: e.HumanSub,
		Trigger: e.Trigger, RuleIDs: e.RuleIDs, PolicyVersion: e.PolicyVersion,
	}
	if r := e.Reservation; r != nil {
		v.Write, v.Amount, v.Currency = r.Write, r.Amount, r.Currency
	}
	return v
}

type approvalView struct {
	ID     contracts.ApprovalID    `json:"id"`
	Status contracts.ApprovalState `json:"status"`
	callView
	RequestedAt time.Time  `json:"requested_at"`
	ExpiresAt   time.Time  `json:"expires_at"`
	DecidedBy   string     `json:"decided_by,omitempty"`
	DecidedAt   *time.Time `json:"decided_at,omitempty"`
}

func viewApproval(t postgres.Ticket) approvalView {
	return approvalView{t.ID, t.Status, viewCall(t.Agent, t.Event), t.RequestedAt, t.ExpiresAt, t.DecidedBy, t.DecidedAt}
}

func (a *App) listApprovals(r *request) (any, error) {
	view := r.URL.Query().Get("view")
	if view != "pending" && view != "closed" {
		return nil, invalid("view must be pending or closed.")
	}
	tickets, err := a.store.Tickets(r.Context(), view == "pending")
	if err != nil {
		return nil, err
	}
	views := []approvalView{}
	for _, t := range tickets {
		views = append(views, viewApproval(t))
	}
	return map[string]any{"approvals": views}, nil
}

func (a *App) showApproval(r *request) (any, error) {
	var id contracts.ApprovalID
	if id.UnmarshalText([]byte(r.PathValue("approval"))) != nil {
		return nil, postgres.ErrNotFound
	}
	t, err := a.store.Ticket(r.Context(), id)
	if err != nil {
		return nil, err
	}
	return viewApproval(t), nil
}

func (a *App) decideApproval(r *request) (any, error) {
	in, err := decode[struct {
		Approve *bool `json:"approve"`
	}](r)
	if err != nil {
		return nil, err
	}
	if in.Approve == nil {
		return nil, invalid("approve is required: true or false.")
	}
	var id contracts.ApprovalID
	if id.UnmarshalText([]byte(r.PathValue("approval"))) != nil {
		return nil, postgres.ErrNotFound
	}
	e, err := a.store.DecideApproval(r.Context(), a.keys, id, r.user.ID, *in.Approve)
	if err != nil {
		return nil, err
	}
	a.export(r.Context(), e)
	return nil, nil
}

func (a *App) listInDoubt(r *request) (any, error) {
	calls, err := a.store.CallsInDoubt(r.Context())
	if err != nil {
		return nil, err
	}
	type view struct {
		ID contracts.ReservationID `json:"id"`
		// Key finds the call in the vendor's own records.
		Key string `json:"idempotency_key"`
		callView
		SentAt time.Time `json:"sent_at,omitzero"`
	}
	views := []view{}
	for _, c := range calls {
		views = append(views, view{c.ID, engine.IdempotencyKey(c.ID), viewCall(c.Agent, c.Event), c.SentAt})
	}
	return map[string]any{"calls": views}, nil
}

func (a *App) reconcileCall(r *request) (any, error) {
	in, err := decode[struct {
		Happened *bool `json:"happened"`
	}](r)
	if err != nil {
		return nil, err
	}
	if in.Happened == nil {
		return nil, invalid("happened is required: true or false.")
	}
	var id contracts.ReservationID
	if id.UnmarshalText([]byte(r.PathValue("reservation"))) != nil {
		return nil, postgres.ErrNotFound
	}
	e, err := a.store.ReconcileReservation(r.Context(), a.keys, id, r.user.ID, *in.Happened)
	if err != nil {
		return nil, err
	}
	a.export(r.Context(), e)
	return nil, nil
}

// export gives the sink a copy of a decision that is already on record.
func (a *App) export(ctx context.Context, e contracts.AuditEvent) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), statusTime)
	defer cancel()
	if err := a.sink.Export(ctx, []contracts.AuditEvent{e}); err != nil {
		a.log.ErrorContext(ctx, "export of a decision failed", "event_id", e.ID, "error", err)
	}
}
