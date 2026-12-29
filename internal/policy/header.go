package policy

import (
	"errors"
	"fmt"
	"strings"

	"github.com/authreins/ztg/pkg/contracts"
)

// HeaderUse says what happens to a header that a vendor has invented.
type HeaderUse string

const (
	// HeaderSend passes it on. The rules see it as an argument with the header's name.
	HeaderSend HeaderUse = "send"
	// HeaderDrop leaves it out. That is only for headers that change nothing, such as statistics
	// about the vendor's own client library.
	HeaderDrop HeaderUse = "drop"
)

// TransportHeader reports whether a header is about how a request travels, and not about what it
// asks for. Agents, their HTTP libraries and the proxies in front of ZTG may send these. ZTG
// passes on none of them but Accept, and writes its own Content-Type and Authorization.
func TransportHeader(name string) bool {
	name = strings.ToLower(name)
	switch name {
	case "accept", "accept-charset", "accept-encoding", "accept-language", "authorization", "cache-control", "connection", "content-length", "content-type",
		"date", "dnt", "expect", "host", "http2-settings", "keep-alive", "origin", "pragma", "priority", "referer", "te", "transfer-encoding",
		"upgrade", "upgrade-insecure-requests", "user-agent",
		// what proxies, load balancers and tracing add
		"baggage", "cdn-loop", "forwarded", "traceparent", "tracestate", "true-client-ip", "via", "x-amzn-trace-id", "x-cloud-trace-context",
		"x-correlation-id", "x-real-ip", "x-request-id", "x-scheme":
		return true
	}
	for _, prefix := range []string{"cf-", "sec-", "x-envoy-", "x-forwarded-"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// Header returns the profile's spelling of a header that agents may send, and what happens to
// it. Both are empty for any other header.
func (p *Profile) Header(name string) (string, HeaderUse) {
	for known, use := range p.Headers {
		if strings.EqualFold(known, name) {
			return known, use
		}
	}
	return "", ""
}

// ReplacesHeader reports whether ZTG writes this header itself, as the idempotency key.
func (p *Profile) ReplacesHeader(name string) bool {
	return p.Idempotency.Strategy == "header" && strings.EqualFold(p.Idempotency.Name, name)
}

func (p *Profile) checkHeaders() error {
	if len(p.Headers) > 0 && p.Kind != contracts.ConnectorOpenAPI {
		// shortcut: MCP servers get none of the agent's headers, revisit when someone needs one.
		return errors.New("headers is only for openapi")
	}
	used := map[string]bool{"cookie": true}
	for _, name := range p.Auth.Headers {
		used[strings.ToLower(name)] = true
	}
	for name, use := range p.Headers {
		if err := checkHeader(name); err != nil {
			return err
		}
		if use != HeaderSend && use != HeaderDrop {
			return fmt.Errorf("the header %q needs send or drop", name)
		}
		if used[strings.ToLower(name)] || TransportHeader(name) || p.ReplacesHeader(name) {
			return fmt.Errorf("the header %q is used twice or has another meaning", name)
		}
		used[strings.ToLower(name)] = true
	}
	return nil
}
