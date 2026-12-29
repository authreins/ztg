package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/authreins/ztg/internal/engine"
	"github.com/authreins/ztg/internal/policy"
	"github.com/authreins/ztg/pkg/contracts"
)

// reply is what an agent gets for a call that was allowed: either the upstream's result, or a
// status of ZTG's own with the reasons.
type reply struct {
	result *mcp.CallToolResult
	status contracts.DenyStatus
	why    []string
}

// callMCP calls a tool of an MCP server. args must be the ones that the engine has checked.
//
// shortcut: every call opens a session of its own, so that agents never share one. That costs
// one or two round trips, revisit when it is too slow for someone.
func (g *Gateway) callMCP(ctx context.Context, d engine.Dispatch, tool string, args map[string]any) (reply, engine.Outcome) {
	conn := d.Connector
	log := g.Log.With("tenant", conn.Tenant.String(), "connector", conn.Slug, "tool", tool)
	secret, err := g.Secrets.Resolve(ctx, conn.Tenant, conn.Secret)
	defer clear(secret)
	if err != nil {
		log.ErrorContext(ctx, "secret_unavailable", "error", err)
		return reply{status: contracts.StatusSecretUnavailable, why: []string{"the connector's key cannot be fetched; an operator must check it"}}, engine.OutcomeNotSent
	}
	watch, client := guarded(g.Client, secret, g.Engine.CallTimeout)
	watch.answer = conn.Operation(tool).Answer
	args = watch.identify(conn.Profile, d.IdempotencyKey, args)

	offered, _ := g.tools.offer(ctx, conn) // only for the version, which may be missing
	session, err := connect(ctx, client, conn.BaseURL, offered.version)
	if err != nil {
		log.WarnContext(ctx, "upstream_unavailable", "error", watch.explain(ctx))
		return reply{status: contracts.StatusUpstreamUnavailable, why: []string{"the connector's server cannot be reached; try again later"}}, engine.OutcomeNotSent
	}
	defer func() { go func() { _ = session.Close() }() }() // the agent need not wait for the goodbye

	watch.calling.Store(true)
	res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
	outcome := watch.outcome(ctx, res, err)
	if err == nil && !res.NeedsInput() {
		if leaks(res, secret) {
			log.ErrorContext(ctx, "secret_withheld")
			return reply{result: text("The connector's server put its key into the answer, so ZTG has withheld the answer. The call was made: do not repeat it.")}, outcome
		}
		res.Meta = nil // it is between ZTG and the server
		return reply{result: res}, outcome
	}

	// Only what the server itself has said is worth repeating.
	said := ""
	if e, ok := errors.AsType[*jsonrpc.Error](err); ok && !errors.Is(err, mcp.ErrConnectionClosed) && !bytes.Contains([]byte(e.Message), secret) {
		said = fmt.Sprintf("the server said: %.500s", e.Message)
	}
	log.WarnContext(ctx, "upstream_failed", "status", watch.answered(), "outcome", int(outcome))
	r := reply{status: contracts.StatusUpstreamUnavailable}
	switch {
	case outcome == engine.OutcomeRejected:
		return reply{result: text("The connector's server refused the call. " + said)}, outcome
	case outcome == engine.OutcomeNotSent:
		r.why = []string{"the connector's server cannot be reached; try again later"}
	case conn.Operation(tool).ActionClass == policy.ActionRead:
		r.why = []string{"the connector's server gave no usable answer; try again later"}
	default:
		r.status = contracts.StatusOutcomeUnknown
		r.why = []string{"the call was sent, but nobody knows whether it happened; do not repeat it until an operator has checked"}
	}
	if err == nil {
		r.why = append(r.why, "the server asked for more input, which ZTG does not pass on")
	} else if said != "" && outcome != engine.OutcomeNotSent {
		r.why = append(r.why, said)
	}
	return r, outcome
}

// identify adds the idempotency key where the connector's profile says. A key from the agent is
// replaced, because it would let a repeated call pass as a new one.
func (g *guard) identify(p *policy.Profile, key string, args map[string]any) map[string]any {
	if p == nil || key == "" {
		return args
	}
	switch p.Idempotency.Strategy {
	case "header":
		g.header, g.value, g.once = p.Idempotency.Name, key, !p.Idempotency.RetrySafe
	case "body_field":
		args = maps.Clone(args)
		args[p.Idempotency.Name] = key
	}
	return args
}

// outcome says how a tool call ended. Whatever is not proven is unknown.
func (g *guard) outcome(ctx context.Context, res *mcp.CallToolResult, err error) engine.Outcome {
	status := g.answered()
	switch {
	case !g.sent.Load():
		return engine.OutcomeNotSent
	case err == nil && res.NeedsInput():
		return engine.OutcomeUnknown
	case err == nil:
		return toolOutcome(g.answer, res)
	case ctx.Err() != nil:
		return engine.OutcomeUnknown
	case status < 200 || status >= 300:
		return engine.HTTPOutcome(status)
	}
	// Code 0 means that there was no error, but there was.
	if e, ok := errors.AsType[*jsonrpc.Error](err); ok && e.Code != 0 {
		return engine.RPCOutcome(e.Code, false)
	}
	return engine.OutcomeUnknown
}

// toolOutcome judges a tool's result, with what the connector's profile says about its answers.
func toolOutcome(spec *policy.AnswerSpec, res *mcp.CallToolResult) engine.Outcome {
	outcome := engine.RPCOutcome(0, res.IsError)
	if outcome == engine.OutcomeDone {
		if data, _ := res.StructuredContent.(map[string]any); !spec.Confirms(data) {
			return engine.OutcomeUnknown
		}
	} else if len(res.Content) == 1 {
		if said, ok := res.Content[0].(*mcp.TextContent); ok && spec.Refuses(said.Text) {
			return engine.OutcomeRejected
		}
	}
	return outcome
}

// httpOutcome is toolOutcome for the answer of a REST API.
func httpOutcome(spec *policy.AnswerSpec, status int, body []byte) engine.Outcome {
	outcome := engine.HTTPOutcome(status)
	var data map[string]any
	if spec != nil {
		_ = json.Unmarshal(body, &data) // no data confirms nothing
	}
	if outcome == engine.OutcomeDone && !spec.Confirms(data) || outcome == engine.OutcomeRejected && spec.Holds(data) {
		return engine.OutcomeUnknown
	}
	return outcome
}

func (g *guard) answered() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.callStatus
}

// leaks reports whether an answer repeats the connector's key.
func leaks(res *mcp.CallToolResult, secret []byte) bool {
	data, err := json.Marshal(res)
	return err != nil || len(secret) > 0 && bytes.Contains(data, secret)
}

func text(msg string) *mcp.CallToolResult {
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: msg}}}
}

// denied is an answer that both a model and a program can read.
func denied(p *contracts.GracefulDenyPayload) *mcp.CallToolResult {
	data, err := json.Marshal(p)
	if err != nil {
		return text("The call was denied.")
	}
	res := text(string(data))
	res.StructuredContent = json.RawMessage(data)
	return res
}

func (r reply) toAgent(id contracts.AuditID) *mcp.CallToolResult {
	if r.result != nil {
		return r.result
	}
	return denied(r.payload(id))
}

func (r reply) payload(id contracts.AuditID) *contracts.GracefulDenyPayload {
	p := &contracts.GracefulDenyPayload{Status: r.status, AuditID: id, Violations: []contracts.Violation{}}
	for _, why := range r.why {
		p.Violations = append(p.Violations, contracts.Violation{Message: why})
	}
	return p
}

// heartbeat keeps the client from giving up while a call waits. It ends when stop is called.
func heartbeat(every time.Duration, beat func(n int)) (stop func()) {
	done, ended := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(ended)
		ticker := time.NewTicker(every)
		defer ticker.Stop()
		for n := 1; ; n++ {
			select {
			case <-done:
				return
			case <-ticker.C:
				beat(n)
			}
		}
	}()
	return func() { close(done); <-ended }
}
