package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"sync"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/authreins/ztg/internal/policy"
)

const (
	discoverTime = 20 * time.Second
	// maxAnswer is for everything that an upstream sends in one session.
	maxAnswer = 8 << 20
)

// UpstreamError says why an upstream did not list its tools. It never quotes the upstream,
// which could repeat the key it was sent.
type UpstreamError struct{ Message string }

func (e *UpstreamError) Error() string { return e.Message }

// ListTools asks an MCP server for its tools. The secret is sent as a bearer token.
//
// shortcut: servers that want their key in another header are not supported, revisit when a
// Connector Profile can say so.
func ListTools(ctx context.Context, client *http.Client, address string, secret []byte) ([]policy.Definition, error) {
	tools, _, err := discover(ctx, client, address, secret)
	return tools, err
}

// discover also returns the protocol version that the server speaks.
func discover(ctx context.Context, client *http.Client, address string, secret []byte) ([]policy.Definition, string, error) {
	ctx, cancel := context.WithTimeout(ctx, discoverTime)
	defer cancel()
	g, limited := guarded(client, secret, discoverTime)
	tools, version, err := listTools(ctx, limited, address)
	if err != nil {
		if e, ok := errors.AsType[*UpstreamError](err); ok {
			return nil, "", e
		}
		return nil, "", &UpstreamError{g.explain(ctx)}
	}
	for _, t := range tools {
		if bytes.Contains(t.JSON, secret) {
			return nil, "", &UpstreamError{"The server put the key into the definition of a tool."}
		}
	}
	return tools, version, nil
}

// connect opens a session with an MCP server. A version that the server is known to speak
// saves asking for it. Nothing is ever sent twice: an upstream that wants more input, or breaks
// off, gets no second try.
func connect(ctx context.Context, client *http.Client, address, version string) (*mcp.ClientSession, error) {
	c := mcp.NewClient(&mcp.Implementation{Name: "ztg", Version: "1"}, &mcp.ClientOptions{
		Capabilities: &mcp.ClientCapabilities{}, MultiRoundTrip: &mcp.MultiRoundTripOptions{Disabled: true},
	})
	return c.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: address, HTTPClient: client, MaxRetries: -1, DisableStandaloneSSE: true, MaxEventSize: maxAnswer,
	}, &mcp.ClientSessionOptions{ProtocolVersion: version})
}

func listTools(ctx context.Context, client *http.Client, address string) ([]policy.Definition, string, error) {
	session, err := connect(ctx, client, address, "")
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = session.Close() }()
	var tools []policy.Definition
	for t, err := range session.Tools(ctx, nil) {
		if err != nil {
			return nil, "", err
		}
		if len(tools) == policy.MaxTools {
			return nil, "", &UpstreamError{fmt.Sprintf("The server has more than %d tools.", policy.MaxTools)}
		}
		d, err := DefineTool(t)
		if err != nil {
			return nil, "", &UpstreamError{fmt.Sprintf("Tool number %d of the server cannot be used: %v.", len(tools)+1, err)}
		}
		tools = append(tools, d)
	}
	return tools, session.InitializeResult().ProtocolVersion, nil
}

// DefineTool hashes what an agent can see of a tool. The metadata is left out, because agents
// do not get it.
func DefineTool(t *mcp.Tool) (policy.Definition, error) {
	visible := *t
	visible.Meta = nil
	data, err := json.Marshal(&visible)
	if err != nil {
		return policy.Definition{}, err
	}
	return policy.Define(t.Name, data)
}

// guard adds the key to each request, limits the answers and remembers what went wrong.
type guard struct {
	next          http.RoundTripper
	authorization string
	// calling is set once the session is open and a tool is called.
	calling atomic.Bool
	// header and value identify the call, if the upstream wants that in a header.
	header, value string
	// once is set if a request must not be repeated even with the same header.
	once bool
	// answer says what the tool's result proves.
	answer *policy.AnswerSpec
	// sent is set as soon as a call may have reached the upstream.
	sent atomic.Bool

	mu   sync.Mutex
	left int64
	// status and err are those of the last answer.
	status int
	err    error
	// callStatus is that of the last answer to a call, or 0. The SDK may say goodbye at any
	// time, which must not change it.
	callStatus int
}

var errTooLarge = errors.New("the answers are too large")

func (g *guard) RoundTrip(r *http.Request) (*http.Response, error) {
	ctx := r.Context()
	calling := g.calling.Load() && r.Method == http.MethodPost
	if calling {
		ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { g.sent.Store(true) }})
	}
	r = r.Clone(ctx)
	r.Header.Set("Authorization", g.authorization)
	if calling && g.header != "" {
		r.Header.Set(g.header, g.value)
		if g.once {
			// Go repeats a request with an Idempotency-Key by itself if the connection breaks.
			r.GetBody = nil
		}
	}
	res, err := g.next.RoundTrip(r)
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.status, g.err = 0, err; err == nil {
		g.status = res.StatusCode
	}
	if calling {
		g.callStatus = g.status
	}
	if err != nil {
		return nil, err
	}
	res.Body = &guardedBody{res.Body, g}
	return res, nil
}

// guarded returns a client that adds the secret to each request, and what watches over it. The
// time limit is also for the goodbye, which has no context.
func guarded(client *http.Client, secret []byte, limit time.Duration) (*guard, *http.Client) {
	// Go cannot wipe this string. Only the caller's copy can be cleared.
	g := &guard{next: client.Transport, authorization: "Bearer " + string(secret), left: maxAnswer}
	limited := *client
	limited.Transport, limited.Timeout = g, limit
	return g, &limited
}

type guardedBody struct {
	io.ReadCloser
	g *guard
}

func (b *guardedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.g.mu.Lock()
	defer b.g.mu.Unlock()
	if b.g.left -= int64(n); b.g.left < 0 {
		b.g.err = errTooLarge
		return 0, errTooLarge
	}
	return n, err
}

func (g *guard) explain(ctx context.Context) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	dns, isDNS := errors.AsType[*net.DNSError](g.err)
	cert, isCert := errors.AsType[*tls.CertificateVerificationError](g.err)
	dial, isNet := errors.AsType[*net.OpError](g.err)
	switch {
	case errors.Is(g.err, ErrPrivateAddress):
		return "The server is in a private network. ZTG connects to those only with ALLOW_PRIVATE_UPSTREAMS=true."
	case errors.Is(g.err, errTooLarge):
		return "The server's list of tools is too large."
	case ctx.Err() != nil:
		return "The server took too long to answer."
	case isDNS && dns.IsNotFound:
		return "There is no server with this name."
	case isCert:
		return "The server's certificate is not valid: " + cert.Err.Error()
	case isNet && dial.Op == "dial":
		return "The server cannot be reached."
	case g.status == http.StatusUnauthorized || g.status == http.StatusForbidden:
		return fmt.Sprintf("The server refused the key, with the status %d.", g.status)
	case g.status >= 300 && g.status < 400:
		return "The server sends ZTG to another address. Enter that one instead."
	case g.status >= 400:
		return fmt.Sprintf("The server answered with the status %d. Check the address.", g.status)
	}
	return "The server does not answer like an MCP server with Streamable HTTP. Check the address."
}
