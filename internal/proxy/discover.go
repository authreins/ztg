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
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/authreins/ztg/internal/policy"
)

const (
	discoverTime = 20 * time.Second
	// maxDiscovery is for all answers together.
	maxDiscovery = 8 << 20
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
	ctx, cancel := context.WithTimeout(ctx, discoverTime)
	defer cancel()
	// Go cannot wipe this string. Only the caller's copy can be cleared.
	g := &guard{next: client.Transport, authorization: "Bearer " + string(secret), left: maxDiscovery}
	limited := *client
	limited.Transport, limited.Timeout = g, discoverTime // also for the goodbye, which has no context

	tools, err := listTools(ctx, &limited, address)
	if err != nil {
		if e, ok := errors.AsType[*UpstreamError](err); ok {
			return nil, e
		}
		return nil, &UpstreamError{g.explain(ctx)}
	}
	for _, t := range tools {
		if bytes.Contains(t.JSON, secret) {
			return nil, &UpstreamError{"The server put the key into the definition of a tool."}
		}
	}
	return tools, nil
}

func listTools(ctx context.Context, client *http.Client, address string) ([]policy.Definition, error) {
	c := mcp.NewClient(&mcp.Implementation{Name: "ztg", Version: "1"}, &mcp.ClientOptions{Capabilities: &mcp.ClientCapabilities{}})
	session, err := c.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: address, HTTPClient: client, MaxRetries: -1, DisableStandaloneSSE: true, MaxEventSize: maxDiscovery,
	}, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = session.Close() }()
	var tools []policy.Definition
	for t, err := range session.Tools(ctx, nil) {
		if err != nil {
			return nil, err
		}
		if len(tools) == policy.MaxTools {
			return nil, &UpstreamError{fmt.Sprintf("The server has more than %d tools.", policy.MaxTools)}
		}
		d, err := DefineTool(t)
		if err != nil {
			return nil, &UpstreamError{fmt.Sprintf("Tool number %d of the server cannot be used: %v.", len(tools)+1, err)}
		}
		tools = append(tools, d)
	}
	return tools, nil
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

	mu   sync.Mutex
	left int64
	// status and err are those of the last answer.
	status int
	err    error
}

var errTooLarge = errors.New("the answers are too large")

func (g *guard) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", g.authorization)
	res, err := g.next.RoundTrip(r)
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.status, g.err = 0, err; err != nil {
		return nil, err
	}
	g.status = res.StatusCode
	res.Body = &guardedBody{res.Body, g}
	return res, nil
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
