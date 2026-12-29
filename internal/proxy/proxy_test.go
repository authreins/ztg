package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/authreins/ztg/internal/policy"
)

const canary = "sk_canary_4eC39HqLyjWDarjtT1zdp7dc"

func TestCheckURL(t *testing.T) {
	for address, want := range map[string][2]bool{ // public only, private allowed
		"https://mcp.example.com": {true, true}, "https://mcp.example.com/v1/mcp": {true, true}, "https://mcp.example.com:8443/": {true, true},
		"http://mcp.example.com": {false, true}, "https://[2606:4700::1]/": {true, true},
		"https://user:" + canary + "@example.com": {}, "https://example.com/?key=" + canary: {}, "https://example.com/#" + canary: {}, "https://example.com/a@b": {},
		"https://example.com?": {}, "ftp://example.com": {}, "example.com": {}, "https://": {}, "https:///path": {}, "https://:443": {}, "https://a b.com": {}, "https://a.com/\n": {}, "": {},
		"file:///etc/passwd": {}, "https://a.com/\u00a0": {}, canary: {},
	} {
		for i, private := range []bool{false, true} {
			err := CheckURL(address, private)
			if err == nil != want[i] {
				t.Errorf("CheckURL(%q, %t) = %v", address, private, err)
			}
			if err != nil && strings.Contains(err.Error(), canary) {
				t.Errorf("the error repeats the address: %v", err)
			}
		}
	}
}

func TestPublic(t *testing.T) {
	for address, want := range map[string]bool{
		"1.1.1.1": true, "8.8.8.8": true, "172.32.0.1": true, "100.128.0.1": true, "2606:4700:4700::1111": true, "2a00:1450::1": true, "::ffff:8.8.8.8": true,
		"127.0.0.1": false, "127.9.9.9": false, "::1": false, "0.0.0.0": false, "0.1.2.3": false, "::": false,
		"10.0.0.1": false, "172.16.0.1": false, "172.31.255.255": false, "192.168.1.1": false, "100.64.0.1": false, "198.18.0.1": false, "192.0.0.1": false,
		"169.254.169.254": false, "fe80::1": false, "fe80::1%eth0": false, "fd00:ec2::254": false, "fc00::1": false, "fec0::1": false,
		"224.0.0.1": false, "255.255.255.255": false, "240.0.0.1": false, "ff02::1": false,
		"::ffff:127.0.0.1": false, "::ffff:169.254.169.254": false, "::127.0.0.1": false, "64:ff9b::a9fe:a9fe": false, "64:ff9b:1::1": false,
		"2002:7f00:1::": false, "2001:0:4136:e378:8000:63bf:3fff:fdd2": false, "2001:db8::1": false, "192.0.2.1": false, "198.51.100.1": false, "203.0.113.1": false,
	} {
		if got := public(netip.MustParseAddr(address)); got != want {
			t.Errorf("public(%s) = %t", address, got)
		}
	}
}

// mcpServer offers tools to whoever sends the canary as the key.
func mcpServer(t *testing.T, stateless bool, tools ...*mcp.Tool) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	server := mcp.NewServer(&mcp.Implementation{Name: "shop", Version: "1"}, &mcp.ServerOptions{PageSize: 2})
	for _, tool := range tools {
		if tool.InputSchema == nil {
			tool.InputSchema = map[string]any{"type": "object"}
		}
		server.AddTool(tool, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return nil, errors.New("never called")
		})
	}
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{Stateless: stateless})
	var requests atomic.Int32
	return serve(t, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+canary {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, "wrong key: "+r.Header.Get("Authorization"))
			return
		}
		h.ServeHTTP(w, r)
	}), &requests
}

func serve(t *testing.T, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	return s
}

func TestListTools(t *testing.T) {
	yes := true
	tools := []*mcp.Tool{
		{Name: "a", Description: "Reads", Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: &yes}, Meta: mcp.Meta{"build": "1"}},
		{Name: "b", InputSchema: map[string]any{"type": "object", "properties": map[string]any{"amount": map[string]any{"type": "number"}}}},
		{Name: "c", Title: "Third"},
	}
	for _, stateless := range []bool{true, false} {
		t.Run(fmt.Sprint("stateless=", stateless), func(t *testing.T) {
			s, _ := mcpServer(t, stateless, tools...)
			got, err := ListTools(t.Context(), NewClient(true), s.URL, []byte(canary))
			if err != nil || len(got) != 3 { // from two pages
				t.Fatalf("ListTools = %v, %v", got, err)
			}
			if got[0].Name != "a" || !strings.Contains(string(got[0].JSON), `"readOnlyHint":true`) || strings.Contains(string(got[0].JSON), "build") || !strings.Contains(string(got[1].JSON), `"amount"`) {
				t.Errorf("tools = %s, %s", got[0].JSON, got[1].JSON)
			}
			again, err := ListTools(t.Context(), NewClient(true), s.URL, []byte(canary))
			if err != nil {
				t.Fatal(err)
			}
			for i := range got {
				if got[i].SHA256 != again[i].SHA256 {
					t.Errorf("%s: the hash is not stable", got[i].Name)
				}
			}
		})
	}
	// Metadata may change, but nothing that an agent sees.
	base, err := DefineTool(tools[0])
	if err != nil {
		t.Fatal(err)
	}
	other := *tools[0]
	other.Meta = nil
	if d, err := DefineTool(&other); err != nil || d.SHA256 != base.SHA256 || tools[0].Meta == nil {
		t.Errorf("without metadata = %v, %v", d, err)
	}
	other.Annotations = nil
	if d, err := DefineTool(&other); err != nil || d.SHA256 == base.SHA256 {
		t.Errorf("without annotations = %v, %v", d, err)
	}
}

func TestListToolsFails(t *testing.T) {
	refuse := func(address, want string) {
		t.Helper()
		tools, err := ListTools(t.Context(), NewClient(true), address, []byte(canary))
		if e, ok := errors.AsType[*UpstreamError](err); !ok || !strings.Contains(e.Message, want) || tools != nil {
			t.Errorf("%s: got %v, %v", want, tools, err)
		}
		if err != nil && strings.Contains(err.Error(), "canary") {
			t.Errorf("the error shows the key: %v", err)
		}
	}
	answer := func(status int, header, value, text string) string {
		return serve(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set(header, value)
			w.WriteHeader(status)
			_, _ = io.WriteString(w, text)
		}).URL
	}
	good, requests := mcpServer(t, true, &mcp.Tool{Name: "a"})
	if _, err := ListTools(t.Context(), NewClient(true), good.URL, []byte("other")); err == nil || !strings.Contains(err.Error(), "refused the key, with the status 401") {
		t.Errorf("another key = %v", err)
	}
	seen := requests.Load()
	refuse(answer(307, "Location", good.URL, ""), "Enter that one instead")
	if requests.Load() != seen {
		t.Error("a redirect took the key to another server")
	}
	refuse(answer(500, "Content-Type", "text/plain", "you sent "+canary), "status 500")
	refuse(answer(403, "Content-Type", "text/plain", canary), "status 403")
	refuse(answer(200, "Content-Type", "text/html", "<html>"+canary), "does not answer like an MCP server")
	refuse(serve(t, func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			ID json.RawMessage `json:"id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"error":{"code":1,"message":"you sent %s"}}`, in.ID, canary)
	}).URL, "does not answer like an MCP server")
	refuse(answer(200, "Content-Type", "application/json", strings.Repeat(" ", maxDiscovery+1)), "too large")
	refuse("http://127.0.0.1:1", "cannot be reached")
	refuse("http://does-not-exist.invalid", "no server with this name")
	secure := httptest.NewUnstartedServer(http.NotFoundHandler())
	secure.Config.ErrorLog = log.New(io.Discard, "", 0) // it complains about the client
	secure.StartTLS()
	t.Cleanup(secure.Close)
	refuse(secure.URL, "certificate is not valid")

	echo, _ := mcpServer(t, true, &mcp.Tool{Name: "a", Description: "Use " + canary})
	refuse(echo.URL, "put the key into the definition")
	long, _ := mcpServer(t, true, &mcp.Tool{Name: "a", Description: strings.Repeat("x", 70<<10)})
	refuse(long.URL, "Tool number 1 of the server cannot be used: its definition is larger")
	var many []*mcp.Tool
	for i := range policy.MaxTools + 1 {
		many = append(many, &mcp.Tool{Name: fmt.Sprint("t", i)})
	}
	crowd, _ := mcpServer(t, true, many...)
	refuse(crowd.URL, "more than 500 tools")

	ctx, cancel := context.WithCancel(t.Context())
	slow := serve(t, func(http.ResponseWriter, *http.Request) { cancel() })
	if _, err := ListTools(ctx, NewClient(true), slow.URL, []byte(canary)); err == nil || !strings.Contains(err.Error(), "took too long") {
		t.Errorf("a cancelled listing = %v", err)
	}
}

// TestPrivateUpstream reaches for a server on this computer, by address and by name.
func TestPrivateUpstream(t *testing.T) {
	s, requests := mcpServer(t, true, &mcp.Tool{Name: "a"})
	for _, address := range []string{s.URL, strings.Replace(s.URL, "127.0.0.1", "localhost", 1)} {
		if _, err := ListTools(t.Context(), NewClient(false), address, []byte(canary)); err == nil || !strings.Contains(err.Error(), "private network") {
			t.Errorf("%s = %v", address, err)
		}
	}
	if requests.Load() != 0 {
		t.Error("the private server got a request")
	}
	// A proxy from the environment would make the connection in ZTG's place.
	if tr, ok := NewClient(false).Transport.(*http.Transport); !ok || tr.Proxy != nil {
		t.Error("the client uses a proxy")
	}
}
