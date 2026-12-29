package control

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/authreins/ztg/internal/auth/login"
	"github.com/authreins/ztg/internal/engine"
	"github.com/authreins/ztg/internal/httpjson"
	"github.com/authreins/ztg/internal/policy"
	"github.com/authreins/ztg/internal/store/postgres"
	"github.com/authreins/ztg/internal/tenant"
	"github.com/authreins/ztg/pkg/contracts"
	"github.com/authreins/ztg/pkg/ext"
)

const (
	// maxBody fits the largest policy document, even with every character escaped.
	maxBody = 2 << 20
	// statusTime is how long an answer waits for Redis, if it only shows its state.
	statusTime = 2 * time.Second
	maxName    = 100
	maxReason  = 500
	// maxHuman fits an email address, or the ID of a person or group.
	maxHuman = 320
)

// endpoint is one route for signed-in users. A nil answer becomes 204 No Content.
type endpoint struct {
	pattern string
	// role is the least that a user needs. Without one, the route refuses everybody.
	role  contracts.Role
	serve func(*request) (any, error)
}

type request struct {
	*http.Request
	w      http.ResponseWriter
	tenant contracts.TenantID
	user   login.User
}

// created is an answer with the status 201.
type created struct{ body any }

// streamed means that the answer is out already.
type streamed struct{}

func (a *App) endpoints(hooks ext.ControlHooks) []endpoint {
	const viewer, approver, admin = contracts.RoleViewer, contracts.RoleApprover, contracts.RoleAdmin
	return []endpoint{
		{"GET /api/v1/capabilities", viewer, func(r *request) (any, error) { return capabilities(r, hooks), nil }},

		{"GET /api/v1/agents", viewer, a.listAgents},
		{"POST /api/v1/agents", admin, a.createAgent},
		{"GET /api/v1/agents/{agent}", viewer, a.showAgent},
		{"PUT /api/v1/agents/{agent}", admin, a.updateAgent},
		{"POST /api/v1/agents/{agent}/clear-taint", admin, a.clearTaint},
		{"GET /api/v1/agents/{agent}/tokens", viewer, a.listTokens},
		{"POST /api/v1/agents/{agent}/tokens", admin, a.mintToken},
		{"POST /api/v1/agents/{agent}/tokens/{token}/revoke", approver, a.revokeToken},

		{"GET /api/v1/pack-templates", viewer, a.listTemplates},
		{"GET /api/v1/packs", viewer, a.listPacks},
		{"POST /api/v1/packs", admin, a.createPack},
		{"GET /api/v1/packs/{pack}", viewer, a.showPack},
		{"PUT /api/v1/packs/{pack}", admin, a.updatePack},
		{"DELETE /api/v1/packs/{pack}", admin, a.deletePack},
		{"GET /api/v1/guardrails", viewer, a.showGuardrails},
		{"PUT /api/v1/guardrails", admin, a.updateGuardrails},

		{"GET /api/v1/connectors", viewer, a.listConnectors},
		{"POST /api/v1/connectors", admin, a.createConnector},
		{"GET /api/v1/connectors/{connector}", viewer, a.showConnector},
		{"PUT /api/v1/connectors/{connector}", admin, a.updateConnector},
		{"DELETE /api/v1/connectors/{connector}", admin, a.deleteConnector},
		{"POST /api/v1/connectors/{connector}/refresh", admin, a.refreshConnector},
		{"POST /api/v1/connectors/{connector}/tools", admin, a.approveTools},
		// A viewer may, because it saves nothing.
		{"POST /api/v1/connectors/{connector}/draft", viewer, a.draftConnector},
		{"GET /api/v1/profiles", viewer, a.listProfiles},
		{"GET /api/v1/profiles/{profile}", viewer, a.showProfile},
		{"PUT /api/v1/profiles/{profile}", admin, a.saveProfile},
		{"DELETE /api/v1/profiles/{profile}", admin, a.deleteProfile},

		{"GET /api/v1/policy", viewer, a.showPolicy},
		{"POST /api/v1/policy/publish", admin, a.publishPolicy},
		// A viewer may, because it changes nothing.
		{"POST /api/v1/policy/simulate", viewer, a.simulate},
		{"POST /api/v1/policy/rollback", admin, a.rollBackPolicy},
		{"GET /api/v1/policy/versions", viewer, a.listVersions},
		{"GET /api/v1/policy/versions/{version}", viewer, a.showVersion},

		{"GET /api/v1/kill-switches", viewer, a.listSwitches},
		// Only an admin can turn one off again.
		{"POST /api/v1/kill-switches", approver, a.setSwitch},

		{"GET /api/v1/approvals", viewer, a.listApprovals},
		{"GET /api/v1/approvals/{approval}", viewer, a.showApproval},
		{"POST /api/v1/approvals/{approval}/decide", approver, a.decideApproval},
		{"GET /api/v1/calls-in-doubt", viewer, a.listInDoubt},
		{"POST /api/v1/calls-in-doubt/{reservation}/reconcile", approver, a.reconcileCall},

		{"GET /api/v1/audit", viewer, a.listAudit},
		{"GET /api/v1/audit/verify", viewer, a.verifyAudit},
		{"GET /api/v1/stream/live", viewer, a.streamLive},
		{"GET /api/v1/stream/logs", viewer, a.streamLogs},
		{"GET /api/v1/runtimes", viewer, a.listRuntimes},
	}
}

// addAPI serves the endpoints to users that provider knows. The caller must protect mux from
// other sites.
func (a *App) addAPI(mux *http.ServeMux, provider ext.AuthProvider, hooks ext.ControlHooks) {
	a.auth = provider
	for _, e := range a.endpoints(hooks) {
		mux.Handle(e.pattern, login.Require(provider, a.store, a.log, a.serveEndpoint(e)))
	}
}

func (a *App) serveEndpoint(e endpoint) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, _ := login.UserFrom(r.Context())
		if e.role == 0 || user.Role < e.role {
			httpjson.Fail(w, forbidden)
			return
		}
		if strings.Contains(r.URL.Path, "\x00") { // Postgres cannot even look for it
			a.fail(w, r, postgres.ErrNotFound)
			return
		}
		id, err := tenant.FromContext(r.Context())
		var answer any
		if err == nil {
			answer, err = e.serve(&request{Request: r, w: w, tenant: id, user: user})
		}
		if err != nil {
			a.fail(w, r, err)
			return
		}
		if r.Method != http.MethodGet && e.role > contracts.RoleViewer {
			a.log.InfoContext(r.Context(), "console_change", "user_id", user.ID, "method", r.Method, "path", r.URL.Path)
		}
		switch v := answer.(type) {
		case nil:
			httpjson.Reply(w, http.StatusNoContent, nil)
		case streamed:
		case created:
			httpjson.Reply(w, http.StatusCreated, v.body)
		default:
			httpjson.Reply(w, http.StatusOK, v)
		}
	})
}

var forbidden = &httpjson.Problem{Status: http.StatusForbidden, Code: "FORBIDDEN", Message: "Your role does not allow this."}

// invalid is the answer to a request that makes no sense.
func invalid(format string, args ...any) error {
	return &httpjson.Problem{Status: http.StatusUnprocessableEntity, Code: "INVALID", Message: fmt.Sprintf(format, args...)}
}

// checkText refuses text that is too long, or that could break a line in a log or a page.
func checkText(field, s string, most int) error {
	if utf8.RuneCountInString(s) > most || strings.ContainsFunc(s, unicode.IsControl) {
		return invalid("The %s can have at most %d characters, on one line.", field, most)
	}
	return nil
}

// invalidPolicy shows why a policy document was refused.
func invalidPolicy(err error) error {
	return &httpjson.Problem{Status: http.StatusUnprocessableEntity, Code: "INVALID_POLICY", Message: err.Error()}
}

// fail answers with the message of a known error, and logs any other.
func (a *App) fail(w http.ResponseWriter, r *http.Request, err error) {
	if p, ok := errors.AsType[*httpjson.Problem](err); ok {
		httpjson.Fail(w, p)
		return
	}
	for _, k := range []struct {
		err    error
		status int
		code   string
	}{
		{postgres.ErrNotFound, http.StatusNotFound, "NOT_FOUND"},
		{postgres.ErrAgentExists, http.StatusConflict, "AGENT_EXISTS"},
		{postgres.ErrPackExists, http.StatusConflict, "PACK_EXISTS"},
		{postgres.ErrPackInUse, http.StatusConflict, "PACK_IN_USE"},
		{postgres.ErrConnectorExists, http.StatusConflict, "CONNECTOR_EXISTS"},
		{postgres.ErrConnectorChanged, http.StatusConflict, "CONNECTOR_CHANGED"},
		{postgres.ErrProfileInUse, http.StatusConflict, "PROFILE_IN_USE"},
		{policy.ErrToolChanged, http.StatusConflict, "TOOL_CHANGED"},
		{postgres.ErrNotPending, http.StatusConflict, "NOT_PENDING"},
		{postgres.ErrNotInDoubt, http.StatusConflict, "NOT_IN_DOUBT"},
		{postgres.ErrUnknownPack, http.StatusUnprocessableEntity, "UNKNOWN_PACK"},
	} {
		if errors.Is(err, k.err) {
			httpjson.Fail(w, &httpjson.Problem{Status: k.status, Code: k.code, Message: k.err.Error()})
			return
		}
	}
	if errors.Is(err, postgres.ErrBadDraft) {
		a.fail(w, r, invalidPolicy(err))
		return
	}
	a.log.ErrorContext(r.Context(), "api_failed", "method", r.Method, "path", r.URL.Path, "error", err)
	if errors.Is(err, engine.ErrCoordUnavailable) {
		httpjson.Fail(w, &httpjson.Problem{Status: http.StatusServiceUnavailable, Code: "COORD_UNAVAILABLE", Message: "Redis does not answer. Try again in a moment."})
		return
	}
	httpjson.Fail(w, &httpjson.Problem{Status: http.StatusInternalServerError, Code: "INTERNAL", Message: "Something went wrong. The log of ztg-control says more."})
}

func decode[T any](r *request) (v T, err error) {
	err = httpjson.Decode(r.w, r.Request, maxBody, &v)
	return v, err
}

// status limits how long an answer waits for Redis.
func (r *request) status() (context.Context, context.CancelFunc) {
	return context.WithTimeout(r.Context(), statusTime)
}

func capabilities(r *request, hooks ext.ControlHooks) any {
	features := map[ext.Feature]bool{}
	for _, f := range ext.Features() {
		features[f] = hooks.Entitlements != nil && hooks.Entitlements.Enabled(r.Context(), r.tenant, f)
	}
	return map[string]any{"edition": hooks.Edition, "features": features}
}
