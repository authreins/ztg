package proxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/authreins/ztg/internal/auth"
	"github.com/authreins/ztg/internal/engine"
	"github.com/authreins/ztg/internal/httpjson"
	"github.com/authreins/ztg/internal/policy"
	"github.com/authreins/ztg/pkg/contracts"
)

// unlistedRoute stands in the audit log for a request that is none of the profile's operations.
const unlistedRoute = "unlisted_route"

// passedOn are the headers of an answer that agents get. Others could set cookies, or mean
// something for ZTG's own address.
var passedOn = []string{
	"Content-Disposition", "Content-Encoding", "Content-Language", "Content-Type", "Etag", "Last-Modified", "Link", "Request-Id", "Retry-After", "X-Request-Id",
	"X-Ratelimit-Limit", "X-Ratelimit-Remaining", "X-Ratelimit-Reset",
}

// apiAnswer is what an agent gets for a call that was allowed.
type apiAnswer struct {
	status int
	header http.Header
	body   []byte
	// own is set if the answer is ZTG's. A status that is not 0 is then the upstream's.
	own *reply
}

// serveAPI handles /t/{tenant}/a/{agent}/http/{connector}/..., where the rest is a path of the
// connector's REST API. The agent gets the upstream's answer. An answer of ZTG's own has the
// header Ztg-Status.
//
// shortcut: an answer is read to its end before it is passed on, up to maxAnswer. Revisit when
// someone needs downloads or streams.
func (g *Gateway) serveAPI(w http.ResponseWriter, r *http.Request, d auth.Delegation, body []byte) {
	leave := g.enter(d.Tenant)
	if leave == nil {
		refuse(w, 0, tooManyCalls())
		return
	}
	defer leave()
	slug := r.PathValue("connector")
	if err := policy.CheckNames(slug, unlistedRoute); err != nil {
		refuse(w, 0, &contracts.GracefulDenyPayload{Status: contracts.StatusInvalidArguments, RetryableWithModification: true, Violations: []contracts.Violation{{Message: err.Error()}}})
		return
	}
	// The path as it was sent. Decoded, "%2F" would look like a slash.
	path := "/" + strings.SplitN(r.URL.EscapedPath(), "/", 8)[7]
	var conn *policy.Connector
	if p, err := g.Engine.Policy(d.Tenant); err == nil { // the engine reports an error itself
		conn = p.Connector(slug)
	}
	op, params, clean := route(conn, r.Method, path)
	tool, args := unlistedRoute, map[string]any{"method": r.Method, "path": fmt.Sprintf("%.500s", path)}
	var in *apiRequest
	unclear := ""
	if op != nil {
		tool = op.Tool
		var err error
		var read map[string]any
		if in, err = parseAPIRequest(r, body, conn.Profile, op, params, clean); err == nil {
			read, err = in.args()
		}
		if err == nil {
			args = read
		} else {
			unclear, args["reason"] = err.Error(), err.Error()
		}
	}

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	defer context.AfterFunc(g.stopping, cancel)()
	var answer apiAnswer
	res := g.Engine.Do(ctx, engine.Call{
		Agent: d, Connector: slug, Tool: tool, Args: args, Unclear: unclear,
		Definition: func(_ context.Context, conn *policy.Connector) (string, error) {
			// The profile may have changed since, or while the call was waiting. The hash
			// covers the operation, but not that args were read in the same way.
			now, params, _ := route(conn, r.Method, path)
			if in == nil || now == nil || !maps.Equal(params, in.params) || !slices.Equal(now.Query, in.op.Query) {
				return "", nil
			}
			if headers, err := vendorHeaders(r.Header, conn.Profile, nil); err != nil || !maps.Equal(headers, in.headers) {
				return "", nil
			}
			def, err := now.Define()
			return def.SHA256, err
		},
	}, func(ctx context.Context, out engine.Dispatch) (outcome engine.Outcome) {
		answer, outcome = g.callAPI(ctx, out, in)
		return outcome
	})
	w.Header().Set("Ztg-Audit-Id", res.AuditID.String())
	switch {
	case res.Deny != nil:
		if op == nil {
			res.Deny.Violations = append(res.Deny.Violations, contracts.Violation{Message: "this address and method are none of the connector's operations"})
		}
		refuse(w, 0, res.Deny)
	case answer.own != nil:
		refuse(w, answer.status, answer.own.payload(res.AuditID))
	default:
		maps.Copy(w.Header(), answer.header)
		w.WriteHeader(answer.status)
		_, _ = w.Write(answer.body) // the client is gone if this fails
	}
}

// route finds the operation of a REST API that a request is for. The tools of an MCP server have
// no method, so there is none.
func route(conn *policy.Connector, method, path string) (*policy.Operation, map[string]any, string) {
	if conn == nil {
		return nil, nil, ""
	}
	return conn.Profile.Match(method, path)
}

// callAPI sends a request to a REST API. in must be what the engine has checked.
func (g *Gateway) callAPI(ctx context.Context, d engine.Dispatch, in *apiRequest) (apiAnswer, engine.Outcome) {
	conn := d.Connector
	log := g.Log.With("tenant", conn.Tenant.String(), "connector", conn.Slug, "tool", in.op.Tool)
	own := func(status contracts.DenyStatus, why string) apiAnswer {
		return apiAnswer{own: &reply{status: status, why: []string{why}}}
	}
	secret, err := g.Secrets.Resolve(ctx, conn.Tenant, conn.Secret)
	defer clear(secret)
	if err != nil {
		log.ErrorContext(ctx, "secret_unavailable", "error", err)
		return own(contracts.StatusSecretUnavailable, "the connector's key cannot be fetched; an operator must check it"), engine.OutcomeNotSent
	}
	r, err := in.build(ctx, conn, secret, d.IdempotencyKey)
	if err != nil {
		log.ErrorContext(ctx, "request_not_built", "error", err)
		return own(contracts.StatusSecretUnavailable, "the connector's key or address cannot be used; an operator must check them"), engine.OutcomeNotSent
	}
	var sent atomic.Bool
	r = r.WithContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { sent.Store(true) }}))
	res, body, err := fetch(g.Client, r)
	switch {
	case !sent.Load():
		log.WarnContext(ctx, "upstream_unavailable", "error", err)
		return own(contracts.StatusUpstreamUnavailable, "the connector's server cannot be reached; try again later"), engine.OutcomeNotSent
	case err != nil || res.StatusCode >= 300 && res.StatusCode < 400:
		log.WarnContext(ctx, "upstream_failed", "error", err)
		if conn.Operation(in.op.Tool).ActionClass == policy.ActionRead {
			return own(contracts.StatusUpstreamUnavailable, "the connector's server gave no usable answer; try again later"), engine.OutcomeUnknown
		}
		return own(contracts.StatusOutcomeUnknown, "the call was sent, but nobody knows whether it happened; do not repeat it until an operator has checked"), engine.OutcomeUnknown
	}
	outcome := httpOutcome(conn.Operation(in.op.Tool).Answer, res.StatusCode, body)
	if res.StatusCode == http.StatusUnauthorized {
		// The agent would take this for a problem with its own token.
		log.ErrorContext(ctx, "key_refused")
		return own(contracts.StatusSecretUnavailable, "the connector's server refused the connector's key; an operator must check it"), outcome
	}
	header := http.Header{}
	watched := bytes.NewBuffer(body)
	for _, name := range passedOn {
		if values := res.Header.Values(name); len(values) > 0 {
			header[name] = values
			watched.WriteString("\n" + strings.Join(values, "\n"))
		}
	}
	for _, part := range confidential(conn.Profile.Auth, secret) {
		if bytes.Contains(watched.Bytes(), part) {
			log.ErrorContext(ctx, "secret_withheld")
			// With the upstream's status, so that no client repeats a call that has worked.
			answer := own(contracts.StatusAnswerWithheld, "the connector's server put its key into the answer, so ZTG has withheld the answer; the call was made")
			answer.status = res.StatusCode
			return answer, outcome
		}
	}
	return apiAnswer{status: res.StatusCode, header: header, body: body}, outcome
}

// fetch returns a complete answer or an error. The error does not quote the address, which has
// the agent's arguments in it.
func fetch(client *http.Client, r *http.Request) (*http.Response, []byte, error) {
	res, err := client.Do(r)
	if e, ok := errors.AsType[*url.Error](err); ok {
		err = e.Err
	}
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxAnswer+1))
	if err == nil && len(body) > maxAnswer {
		err = errTooLarge
	}
	return res, body, err
}

// refuse sends an answer of ZTG's own. status is 0 if it follows from the payload.
func refuse(w http.ResponseWriter, status int, p *contracts.GracefulDenyPayload) {
	if status == 0 {
		status = httpStatus(p.Status)
	}
	w.Header().Set("Ztg-Status", string(p.Status))
	if p.RetryAfter > 0 {
		w.Header().Set("Retry-After", strconv.FormatInt(p.RetryAfter, 10))
	}
	httpjson.Reply(w, status, p)
}

// httpStatus never makes a stopped call look like a success, or like a problem with the token.
func httpStatus(s contracts.DenyStatus) int {
	switch s {
	case contracts.StatusInvalidArguments:
		return http.StatusBadRequest
	case contracts.StatusPolicyDenied, contracts.StatusRuleEvalError, contracts.StatusAgentRevoked, contracts.StatusQuotaExceeded,
		contracts.StatusPendingApproval, contracts.StatusApprovalDenied, contracts.StatusApprovalExpired:
		return http.StatusForbidden
	case contracts.StatusInDoubtConflict, contracts.StatusCallInProgress:
		return http.StatusConflict
	case contracts.StatusTooManyCalls:
		return http.StatusTooManyRequests
	case contracts.StatusUpstreamUnavailable, contracts.StatusOutcomeUnknown:
		return http.StatusBadGateway
	case contracts.StatusInternalError:
		return http.StatusInternalServerError
	}
	return http.StatusServiceUnavailable
}
