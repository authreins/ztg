package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/authreins/ztg/internal/auth"
	"github.com/authreins/ztg/internal/engine"
	"github.com/authreins/ztg/internal/httpjson"
	"github.com/authreins/ztg/internal/policy"
	"github.com/authreins/ztg/pkg/contracts"
	"github.com/authreins/ztg/pkg/ext"
)

const (
	// DefaultMaxCalls is how many calls of one tenant a runtime works on at once. It is more
	// than engine.DefaultMaxHeld, so that calls which wait for people leave room for others.
	DefaultMaxCalls = 200
	// DefaultHeartbeat is how often a client hears that its call is still running.
	DefaultHeartbeat = 5 * time.Second

	maxRequest = 1 << 20
	readTime   = 30 * time.Second
	// writeTime is how long a client may take to accept a part of an answer.
	writeTime = 30 * time.Second

	// separator stands between a connector and its tool. A slug never has an underscore, so
	// the first one ends it.
	separator = "__"
)

const instructions = `Tools are named connector__tool. If a result has the status PENDING_APPROVAL, a person must approve the call: make the same call again after retry_after_seconds. Never repeat a call whose status is OUTCOME_UNKNOWN or IN_DOUBT_CONFLICT.`

// Gateway is what agents talk to.
type Gateway struct {
	Engine *engine.Engine
	// TokenKey verifies agent tokens.
	TokenKey auth.PublicKey
	// Policy returns a tenant's current policy. It is asked only for tenants with a valid
	// token, and may take the time to load the tenant.
	Policy  func(context.Context, contracts.TenantID) (*policy.Compiled, error)
	Secrets ext.SecretResolver
	// Client connects to the upstreams, see NewClient.
	Client *http.Client
	Log    *slog.Logger
	Now    func() time.Time
	// Usually DefaultMaxCalls and DefaultHeartbeat.
	MaxCalls  int
	Heartbeat time.Duration

	tools catalog
	// stopping ends when the runtime shuts down.
	stopping context.Context
	stop     context.CancelFunc

	mu    sync.Mutex
	busy  map[contracts.TenantID]int
	calls sync.WaitGroup
}

// Handler serves /t/{tenant}/a/{agent}/mcp, and the REST APIs under /t/{tenant}/a/{agent}/http.
// It keeps nothing between requests, so a client may reach another runtime every time.
func (g *Gateway) Handler() http.Handler {
	g.tools.client, g.tools.secrets, g.tools.log, g.tools.now = g.Client, g.Secrets, g.Log, g.Now
	g.stopping, g.stop = context.WithCancel(context.Background())
	h := mcp.NewStreamableHTTPHandler(g.server, &mcp.StreamableHTTPOptions{
		Stateless: true, MaxRequestBodyBytes: maxRequest, StreamKeepAlive: 15 * time.Second,
		// A page that rebinds its DNS name to this address still has no agent token.
		DisableLocalhostProtection: true,
	})
	mux := http.NewServeMux()
	mux.HandleFunc("POST /t/{tenant}/a/{agent}/mcp", g.verified(func(w http.ResponseWriter, r *http.Request, d auth.Delegation, body []byte) {
		r = r.WithContext(context.WithValue(r.Context(), callerKey{}, d))
		r.Body = io.NopCloser(bytes.NewReader(body))
		h.ServeHTTP(w, r)
	}))
	mux.HandleFunc("/t/{tenant}/a/{agent}/http/{connector}/{path...}", g.verified(g.serveAPI))
	return http.NewCrossOriginProtection().Handler(mux)
}

// verified passes on requests with a valid token, and with their whole body.
func (g *Gateway) verified(next func(http.ResponseWriter, *http.Request, auth.Delegation, []byte)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		d, problem := g.authenticate(r)
		if problem != nil {
			if problem.Status == http.StatusUnauthorized {
				w.Header().Set("WWW-Authenticate", "Bearer")
			}
			httpjson.Fail(w, problem)
			return
		}
		rc := http.NewResponseController(w)
		_ = rc.SetReadDeadline(time.Now().Add(readTime))
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequest))
		if err != nil {
			httpjson.Fail(w, &httpjson.Problem{Status: http.StatusRequestEntityTooLarge, Code: "BAD_REQUEST", Message: "The request is too large, or did not arrive in time."})
			return
		}
		_ = rc.SetReadDeadline(time.Time{}) // the call may take longer
		defer func() { _ = rc.SetWriteDeadline(time.Time{}) }()
		next(patientWriter{w, rc}, r, d, body)
	}
}

// Stop ends the calls that wait for a person, whose agents are told to ask again, and the reads.
// A write that is on its way goes on. Call it after Handler.
func (g *Gateway) Stop() { g.stop() }

// Wait returns once no call is running, also those whose client is gone.
func (g *Gateway) Wait() { g.calls.Wait() }

type callerKey struct{}

// authenticate checks the token against the URL.
func (g *Gateway) authenticate(r *http.Request) (auth.Delegation, *httpjson.Problem) {
	scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if !strings.EqualFold(scheme, "Bearer") {
		token = ""
	}
	d, err := auth.Verify(g.TokenKey, token, g.Now(), func(tenant contracts.TenantID) (contracts.AgentID, error) {
		p, err := g.Policy(r.Context(), tenant)
		if err != nil {
			return contracts.AgentID{}, err
		}
		return p.Agent(r.PathValue("tenant"), r.PathValue("agent")), nil
	})
	if err == nil {
		return d, nil
	}
	// The log has the reason. The caller learns only what an agent's owner can act on.
	g.Log.WarnContext(r.Context(), "agent_refused", "error", err)
	switch {
	case errors.Is(err, auth.ErrInvalidToken):
		return d, &httpjson.Problem{Status: http.StatusUnauthorized, Code: "INVALID_TOKEN", Message: "The agent token is missing, expired or not for this address."}
	case errors.Is(err, policy.ErrOldBundle):
		return d, &httpjson.Problem{Status: http.StatusServiceUnavailable, Code: string(contracts.StatusPolicyUnavailable), Message: "The policy was published by an older version of ZTG. An operator must publish it again."}
	case errors.Is(err, policy.ErrNoBundle):
		return d, &httpjson.Problem{Status: http.StatusServiceUnavailable, Code: string(contracts.StatusPolicyUnavailable), Message: "No policy has been published yet.", RetryAfter: 5}
	}
	return d, &httpjson.Problem{Status: http.StatusServiceUnavailable, Code: string(contracts.StatusPolicyUnavailable), Message: "The policy cannot be loaded at the moment.", RetryAfter: 5}
}

// server makes the MCP server for one request.
func (g *Gateway) server(r *http.Request) *mcp.Server {
	d, ok := r.Context().Value(callerKey{}).(auth.Delegation)
	if !ok {
		return nil
	}
	s := mcp.NewServer(&mcp.Implementation{Name: "ztg", Version: "1"}, &mcp.ServerOptions{
		Instructions: instructions,
		Capabilities: &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{}},
		SetCacheable: func(_ context.Context, _ mcp.Request, c *mcp.Cacheable) { *c = private },
	})
	s.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (res mcp.Result, err error) {
			defer func() {
				// This runs outside of net/http, where a panic would stop the whole runtime.
				if p := recover(); p != nil {
					g.Log.ErrorContext(ctx, "panic", "error", p, "stack", string(debug.Stack()))
					res, err = nil, &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: "internal error"}
				}
			}()
			switch req := req.(type) {
			case *mcp.ListToolsRequest:
				return g.listTools(r.Context(), d)
			case *mcp.CallToolRequest:
				// ctx reaches the client. The request's own context tells when it is gone.
				return g.callTool(r.Context(), d, r.Header, req.Params, func(n int, msg string) {
					_ = req.Session.NotifyProgress(ctx, &mcp.ProgressNotificationParams{ProgressToken: req.Params.GetProgressToken(), Progress: float64(n), Message: msg})
				})
			}
			return next(ctx, method, req)
		}
	})
	return s
}

// private keeps the answers for one agent out of shared caches.
var private = mcp.Cacheable{CacheScope: "private"}

// listTools shows the tools that the agent can use: approved, unchanged since, and allowed by a
// rule. If a server cannot be asked, only its own tools are missing.
func (g *Gateway) listTools(ctx context.Context, d auth.Delegation) (mcp.Result, error) {
	leave := g.enter(d.Tenant)
	if leave == nil {
		return nil, &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: "too many calls at once; try again in a moment"}
	}
	defer leave()
	if err := g.Engine.Revocations.Check(d.Tenant, d.Agent, d.ID); err != nil {
		msg := "this agent has been switched off"
		if !errors.Is(err, engine.ErrRevoked) {
			msg = "it is not known whether this agent is switched off; try again later"
		}
		return nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidRequest, Message: msg}
	}
	p, err := g.Engine.Policy(d.Tenant)
	if err != nil {
		return nil, &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: "no policy is available; try again later"}
	}
	var groups []string
	if d.Human != nil {
		groups = d.Human.Groups
	}
	all := p.Connectors()
	lists := make([][]*mcp.Tool, len(all))
	var wg sync.WaitGroup
	for i, conn := range all {
		visible := func(tool string) bool { return p.Visible(d.Agent, conn.Slug, tool, groups) }
		if conn.Kind != contracts.ConnectorMCP || !anyTool(conn, visible) {
			continue
		}
		wg.Go(func() {
			offered, err := g.tools.offer(ctx, conn)
			if err != nil {
				return // the catalog has logged it
			}
			for _, def := range offered.tools {
				if visible(def.Name) && def.SHA256 == conn.ApprovedSHA256(def.Name) {
					t := new(mcp.Tool)
					if err := json.Unmarshal(def.JSON, t); err == nil {
						t.Name = conn.Slug + separator + def.Name
						lists[i] = append(lists[i], t)
					}
				}
			}
		})
	}
	wg.Wait()
	res := &mcp.ListToolsResult{Tools: []*mcp.Tool{}, Cacheable: private}
	for _, tools := range lists {
		res.Tools = append(res.Tools, tools...)
	}
	return res, nil
}

func anyTool(conn *policy.Connector, ok func(string) bool) bool {
	for _, t := range conn.Tools {
		if ok(t.Name) {
			return true
		}
	}
	return false
}

func (g *Gateway) callTool(ctx context.Context, d auth.Delegation, header http.Header, in *mcp.CallToolParamsRaw, progress func(int, string)) (mcp.Result, error) {
	leave := g.enter(d.Tenant)
	if leave == nil {
		return denied(tooManyCalls()), nil
	}
	defer leave()
	slug, tool, ok := strings.Cut(in.Name, separator)
	if !ok || policy.CheckNames(slug, tool) != nil {
		return nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "unknown tool: names look like connector" + separator + "tool"}
	}
	unclear := ""
	args, err := policy.ParseArgs(in.Arguments)
	if err == nil {
		// shortcut: no header is passed on to MCP servers, revisit when someone needs one.
		_, err = vendorHeaders(header, nil, isMCPHeader)
	}
	if err != nil {
		unclear, args = err.Error(), map[string]any{"reason": err.Error()}
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(g.stopping, cancel)()
	var waiting atomic.Bool
	if in.GetProgressToken() != nil {
		defer heartbeat(g.Heartbeat, func(n int) {
			msg := "The call is running."
			if waiting.Load() {
				msg = "A person must approve this call."
			}
			progress(n, msg)
		})()
	}
	var answer reply
	res := g.Engine.Do(ctx, engine.Call{
		Agent: d, Connector: slug, Tool: tool, Args: args, Unclear: unclear, OnWait: func() { waiting.Store(true) },
		Definition: func(ctx context.Context, conn *policy.Connector) (string, error) {
			if conn.Kind != contracts.ConnectorMCP {
				return "", nil // its tools are not called through this address
			}
			offered, err := g.tools.offer(ctx, conn)
			return offered.sha256(tool), err
		},
	}, func(ctx context.Context, out engine.Dispatch) (outcome engine.Outcome) {
		waiting.Store(false)
		answer, outcome = g.callMCP(ctx, out, tool, args)
		return outcome
	})
	if res.Deny != nil {
		return denied(res.Deny), nil
	}
	return answer.toAgent(res.AuditID), nil
}

func tooManyCalls() *contracts.GracefulDenyPayload {
	return &contracts.GracefulDenyPayload{
		Status: contracts.StatusTooManyCalls, RetryAfter: 1, Violations: []contracts.Violation{{Message: "too many calls are running at once; try again in a moment"}},
	}
}

// enter takes one of the tenant's places, or returns nil if there is none left.
func (g *Gateway) enter(tenant contracts.TenantID) (leave func()) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.busy[tenant] >= g.MaxCalls {
		return nil
	}
	if g.busy == nil {
		g.busy = map[contracts.TenantID]int{}
	}
	g.busy[tenant]++
	g.calls.Add(1)
	return func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		if g.busy[tenant]--; g.busy[tenant] == 0 {
			delete(g.busy, tenant)
		}
		g.calls.Done()
	}
}

// Calls counts a tenant's calls that are in progress.
func (g *Gateway) Calls(tenant contracts.TenantID) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.busy[tenant]
}

// patientWriter gives up on a client that does not read its answer.
type patientWriter struct {
	http.ResponseWriter
	rc *http.ResponseController
}

func (w patientWriter) Write(p []byte) (int, error) {
	if err := w.rc.SetWriteDeadline(time.Now().Add(writeTime)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return 0, fmt.Errorf("set the time limit: %w", err)
	}
	return w.ResponseWriter.Write(p)
}

func (w patientWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
