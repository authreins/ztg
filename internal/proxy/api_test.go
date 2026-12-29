package proxy

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/authreins/ztg/internal/engine"
	"github.com/authreins/ztg/internal/policy"
	"github.com/authreins/ztg/pkg/contracts"
)

const restProfile = `version: 1
name: rest
kind: openapi
auth: {scheme: bearer}
idempotency: {strategy: none}
headers: {X-Version: send, X-Client-Stats: drop}
operations:
  - {tool: list, method: GET, path: /v1/items, action_class: read}
  - {tool: get, method: GET, path: "/v1/items/{item}", action_class: read}
  - {tool: create, method: POST, path: /v1/items, action_class: write}
  - {tool: change, method: PATCH, path: "/v1/items/{item}", query: [dry], action_class: write}
  - {tool: drop, method: DELETE, path: "/v1/items/{item}", action_class: write}
  - {tool: new, method: POST, path: /v1/new, action_class: write}
  - {tool: ask, method: POST, path: /v1/ask, action_class: write}
`

// vendor is a REST API that writes down what it gets.
type vendor struct {
	*httptest.Server
	mu     sync.Mutex
	got    []string // "METHOD address body"
	header http.Header
	answer http.HandlerFunc
}

func newVendor(t *testing.T) *vendor {
	t.Helper()
	v := &vendor{}
	v.Server = serve(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		v.mu.Lock()
		v.got = append(v.got, strings.TrimSpace(fmt.Sprintf("%s %s %s", r.Method, r.RequestURI, body)))
		v.header = r.Header.Clone()
		answer := v.answer
		v.mu.Unlock()
		if answer != nil {
			answer(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"i1"}`)
	})
	return v
}

func (v *vendor) take() (got []string, header http.Header) {
	v.mu.Lock()
	defer v.mu.Unlock()
	got, v.got = v.got, nil
	return got, v.header
}

// rest adds a REST API to a world, with all operations approved but "new".
func (w *world) rest(v *vendor, profile string) {
	w.Helper()
	p, err := policy.ParseProfile([]byte(profile))
	if err != nil {
		w.Fatal(err)
	}
	offers, err := p.Offers()
	if err != nil {
		w.Fatal(err)
	}
	c := contracts.Connector{Slug: "rest", Kind: contracts.ConnectorOpenAPI, BaseURL: v.URL + "/base/", Secret: contracts.SecretRef{Provider: contracts.SecretSandbox}, Profile: profile}
	for _, d := range offers {
		if d.Name != "new" {
			c.Tools = append(c.Tools, contracts.ApprovedTool{Name: d.Name, SHA256: d.SHA256})
		}
	}
	w.connectors = append(slices.DeleteFunc(w.connectors, func(c contracts.Connector) bool { return c.Slug == "rest" }), c)
	w.publish()
}

type answered struct {
	status int
	header http.Header
	body   string
	contracts.GracefulDenyPayload
}

// send makes a request like any HTTP client. address starts after ".../http".
func (w *world) send(ctx context.Context, method, address, kind, body string, header ...string) (answered, error) {
	w.Helper()
	r, err := http.NewRequestWithContext(ctx, method, w.srv.URL+"/t/acme/a/bot/http"+address, strings.NewReader(body))
	if err != nil {
		w.Fatal(err)
	}
	r.Header.Set("Authorization", "Bearer "+w.token())
	if kind != "" {
		r.Header.Set("Content-Type", kind)
	}
	for i := 0; i < len(header); i += 2 {
		r.Header.Set(header[i], header[i+1])
	}
	res, err := http.DefaultTransport.RoundTrip(r)
	if err != nil {
		return answered{}, err
	}
	defer func() { _ = res.Body.Close() }()
	data, err := io.ReadAll(res.Body)
	if err != nil {
		w.Fatal(err)
	}
	a := answered{status: res.StatusCode, header: res.Header, body: string(data)}
	if own := res.Header.Get("Ztg-Status"); own != "" && method != "HEAD" {
		if err := json.Unmarshal(data, &a.GracefulDenyPayload); err != nil || string(a.Status) != own || len(a.Violations) == 0 {
			w.Errorf("%s %s: Ztg-Status %q with %s", method, address, own, data)
		}
	}
	if strings.Contains(string(data)+fmt.Sprint(res.Header), "canary") {
		w.Errorf("the agent got the key: %s %v", data, res.Header)
	}
	return a, nil
}

func (w *world) api(method, address, kind, body string, header ...string) answered {
	w.Helper()
	a, err := w.send(w.Context(), method, address, kind, body, header...)
	if err != nil {
		w.Fatal(err)
	}
	return a
}

const jsonBody, formBody = "application/json", "application/x-www-form-urlencoded"

func TestAPISendsWhatWasChecked(t *testing.T) {
	v := newVendor(t)
	w := newWorld(t)
	w.rest(v, restProfile)
	for name, tt := range map[string]struct {
		method, address, kind, body string
		sent, args                  string
	}{
		"plain read":        {"GET", "/rest/v1/items", "", "", "GET /base/v1/items", `{}`},
		"query":             {"GET", "/rest/v1/items?limit=3&&after=a+b%26c&flag", "", "", "GET /base/v1/items?limit=3&after=a+b%26c&flag=", `{"after":"a b\u0026c","flag":"","limit":"3"}`},
		"path":              {"GET", "/rest/v1/items/a%40b%C3%A9", "", "", "GET /base/v1/items/a@b%C3%A9", `{"item":"a@bé"}`},
		"JSON":              {"POST", "/rest/v1/items", jsonBody, ` { "b": 1.50, "a": "x", "c": {"d":[1,null]} } `, `POST /base/v1/items {"a":"x","b":1.5,"c":{"d":[1,null]}}`, `{"a":"x","b":1.5,"c":{"d":[1,null]}}`},
		"JSON with charset": {"POST", "/rest/v1/items", "application/json; charset=utf-8", `{"a":9007199254740993}`, `POST /base/v1/items {"a":9007199254740993}`, `{"a":9007199254740993}`},
		"empty JSON":        {"POST", "/rest/v1/items", jsonBody, `{}`, `POST /base/v1/items {}`, `{}`},
		"no body":           {"POST", "/rest/v1/items", "", "", `POST /base/v1/items`, `{}`},
		"form":              {"POST", "/rest/v1/items", formBody, "To=%2B12025550123&Body=hi+there", "POST /base/v1/items To=%2B12025550123&Body=hi+there", `{"Body":"hi there","To":"[REDACTED]"}`},
		"nested form":       {"POST", "/rest/v1/items", formBody, "metadata[order]=5&items[0][n]=1&expand[]=a&expand[]=b", "POST /base/v1/items metadata%5Border%5D=5&items%5B0%5D%5Bn%5D=1&expand%5B%5D=a&expand%5B%5D=b", `{"expand":["a","b"],"items":{"0":{"n":"1"}},"metadata":{"order":"5"}}`},
		"all three":         {"PATCH", "/rest/v1/items/7?dry=1", jsonBody, `{"n":2}`, `PATCH /base/v1/items/7?dry=1 {"n":2}`, `{"dry":"1","item":"7","n":2}`},
		"delete":            {"DELETE", "/rest/v1/items/7", "", "", "DELETE /base/v1/items/7", `{"item":"7"}`},
	} {
		w.bus.events = nil
		a := w.api(tt.method, tt.address, tt.kind, tt.body)
		got, header := v.take()
		w.want(name+": sent", got, []string{tt.sent})
		w.want(name+": answer", []any{a.status, a.body, a.header.Get("Content-Type"), a.header.Get("Ztg-Status")}, []any{200, `{"id":"i1"}`, "application/json", ""})
		w.want(name+": key", header.Get("Authorization"), "Bearer "+canary)
		if len(w.bus.events) == 0 || string(w.bus.events[0].RedactedArgs) != tt.args || a.header.Get("Ztg-Audit-Id") != w.bus.events[0].ID.String() {
			t.Errorf("%s: audited %+v, want %s", name, w.bus.events, tt.args)
		}
	}

	// Only what ZTG knows the meaning of is passed on.
	w.bus.events = nil
	w.api("GET", "/rest/v1/items", "", "", "Accept", "text/csv", "X-Forwarded-Host", "x", "User-Agent", "agent/1", "x-client-stats", "s", "x-version", "2026-06-24")
	_, header := v.take()
	var names []string
	for name := range header {
		names = append(names, name)
	}
	slices.Sort(names)
	w.want("headers", names, []string{"Accept", "Accept-Encoding", "Authorization", "User-Agent", "X-Version"})
	w.want("values", []string{header.Get("Accept"), header.Get("User-Agent"), header.Get("X-Version")}, []string{"text/csv", "ztg", "2026-06-24"})
	w.want("audited", string(w.bus.events[0].RedactedArgs), `{"X-Version":"2026-06-24"}`)
}

// TestAPIHeaders makes sure that no call goes out without a header that would have changed its
// meaning.
func TestAPIHeaders(t *testing.T) {
	v := newVendor(t)
	w := newWorld(t)
	w.rest(v, restProfile)
	for name, tt := range map[string]struct {
		header http.Header
		want   string
	}{
		"another account": {http.Header{"Stripe-Account": {"acct_private"}}, "Stripe-Account"},
		"another context": {http.Header{"Stripe-Context": {"acct_private"}}, "Stripe-Context"},
		"no value":        {http.Header{"Stripe-Account": {""}}, "Stripe-Account"},
		"lower case":      {http.Header{"stripe-account": {"acct_private"}}, "Stripe-Account"},
		"cookies":         {http.Header{"Cookie": {"private=1"}}, "Cookie"},
		"another method":  {http.Header{"X-Http-Method-Override": {"DELETE"}}, "X-Http-Method-Override"},
		"a key":           {http.Header{"X-Api-Key": {"private"}}, "X-Api-Key"},
		"a condition":     {http.Header{"If-Match": {"private"}}, "If-Match"},
		"an ID":           {http.Header{"Idempotency-Key": {"private"}}, "Idempotency-Key"},
		"compressed":      {http.Header{"Content-Encoding": {"gzip"}}, "Content-Encoding"},
		"two versions":    {http.Header{"X-Version": {"private", "2"}}, "must have one value"},
		"not UTF-8":       {http.Header{"X-Version": {"private\xff"}}, "must have one value"},
		"among others":    {http.Header{"Accept": {"a"}, "Stripe-Account": {"acct_private"}, "X-Version": {"1"}}, "Stripe-Account"},
	} {
		for _, method := range []string{"GET", "POST"} {
			w.bus.events = nil
			r, err := http.NewRequestWithContext(t.Context(), method, w.srv.URL+"/t/acme/a/bot/http/rest/v1/items", nil)
			if err != nil {
				t.Fatal(err)
			}
			r.Header = tt.header.Clone()
			r.Header.Set("Authorization", "Bearer "+w.token())
			res, err := http.DefaultTransport.RoundTrip(r)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(res.Body)
			_ = res.Body.Close()
			if res.StatusCode != 400 || res.Header.Get("Ztg-Status") != "INVALID_ARGUMENTS" || !strings.Contains(string(body), tt.want) || strings.Contains(string(body), "private") {
				t.Errorf("%s %s = %d %s", method, name, res.StatusCode, body)
			}
			if got, _ := v.take(); len(got) != 0 {
				t.Errorf("%s %s was sent: %q", method, name, got)
			}
			tool := map[string]string{"GET": "list", "POST": "create"}[method]
			if e := w.bus.events; len(e) != 1 || e[0].Tool != tool || e[0].DenyStatus != contracts.StatusInvalidArguments || e[0].Decision != contracts.EffectDeny || res.Header.Get("Ztg-Audit-Id") != e[0].ID.String() ||
				!strings.Contains(string(e[0].RedactedArgs), tt.want) || strings.Contains(string(e[0].RedactedArgs), "private") {
				t.Errorf("%s %s: audited %+v", method, name, e)
			}
		}
	}

	// Headers after the body are too late for the checks of most servers, but not of all.
	r, err := http.NewRequestWithContext(t.Context(), "POST", w.srv.URL+"/t/acme/a/bot/http/rest/v1/items", struct{ io.Reader }{strings.NewReader("a=1")})
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Authorization", "Bearer "+w.token())
	r.Header.Set("Content-Type", formBody)
	r.Trailer = http.Header{"Stripe-Account": {"acct_1"}}
	res, err := http.DefaultTransport.RoundTrip(r)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	got, _ := v.take()
	w.want("a header after the body", []any{res.StatusCode, len(got)}, []any{400, 0})

	// The rules see the headers that go out.
	w.want("sent header", w.api("POST", "/rest/v1/items", "", "", "X-Version", "blocked").Status, "POLICY_DENIED")
}

func TestAPIRefusesUnclearRequests(t *testing.T) {
	v := newVendor(t)
	w := newWorld(t)
	w.rest(v, restProfile)
	deep := "a" + strings.Repeat("[b]", 9) + "=1"
	for name, tt := range map[string][5]string{
		"twice in the query":       {"GET", "/rest/v1/items?a=1&a=2", "", "", "more than once"},
		"twice in the form":        {"POST", "/rest/v1/items", formBody, "a=1&a=2", "more than once"},
		"twice, once encoded":      {"GET", "/rest/v1/items?a=1&%61=2", "", "", "more than once"},
		"in capitals in the query": {"GET", "/rest/v1/items?a=1&A=2", "", "", "more than once"},
		"in capitals in a list":    {"GET", "/rest/v1/items?a[]=1&A[]=2", "", "", "more than once"},
		"in capitals in a form":    {"POST", "/rest/v1/items", formBody, "payment[amount]=1&payment[Amount]=9000", "more than once"},
		"twice in the JSON":        {"POST", "/rest/v1/items", jsonBody, `{"a":1,"a":2}`, "duplicate"},
		"twice, deep in the JSON":  {"POST", "/rest/v1/items", jsonBody, `{"o":[{"a":1,"a":2}]}`, "duplicate"},
		"twice, once escaped":      {"POST", "/rest/v1/items", jsonBody, `{"a":1,"\u0061":2}`, "duplicate"},
		"capitals inside the JSON": {"POST", "/rest/v1/items", jsonBody, `{"payment":{"amount":1,"Amount":9000}}`, "more than once"},
		"query and JSON":           {"POST", "/rest/v1/items?amount=1", jsonBody, `{"amount":900}`, "belongs in the body"},
		"query and form":           {"POST", "/rest/v1/items?amount=1", formBody, `amount=900`, "belongs in the body"},
		"only in the query":        {"POST", "/rest/v1/items?amount=1", formBody, `charge=c`, "belongs in the body"},
		"query without a body":     {"POST", "/rest/v1/items?amount=1", "", "", "belongs in the body"},
		"nested in the query":      {"POST", "/rest/v1/items?a[x]=1", formBody, `b=900`, "belongs in the body"},
		"another case in a query":  {"PATCH", "/rest/v1/items/7?DRY=1", "", "", "belongs in the body"},
		"query field in the body":  {"PATCH", "/rest/v1/items/7", jsonBody, `{"Dry":1}`, "belongs in the query"},
		"header in the query":      {"GET", "/rest/v1/items?X-Version=1", "", "", "must be a header"},
		"header in the form":       {"POST", "/rest/v1/items", formBody, "x-version=1", "must be a header"},
		"header in the JSON":       {"POST", "/rest/v1/items", jsonBody, `{"X-Client-Stats":1}`, "must be a header"},
		"path and JSON":            {"PATCH", "/rest/v1/items/7", jsonBody, `{"item":"8"}`, "more than once"},
		"path and query":           {"GET", "/rest/v1/items/7?item=8", "", "", "more than once"},
		"in capitals":              {"POST", "/rest/v1/items", jsonBody, `{"to":"1","To":"2"}`, "more than once"},
		"text and object":          {"POST", "/rest/v1/items", formBody, "a=1&a[b]=2", "more than once"},
		"object and text":          {"POST", "/rest/v1/items", formBody, "a[b]=2&a=1", "more than once"},
		"text and list":            {"POST", "/rest/v1/items", formBody, "a=1&a[]=2", "more than once"},
		"list and text":            {"POST", "/rest/v1/items", formBody, "a[]=2&a=1", "more than once"},
		"list and object":          {"POST", "/rest/v1/items", formBody, "a[]=2&a[b]=1", "more than once"},
		"the same field twice":     {"POST", "/rest/v1/items", formBody, "a[b]=2&a[b]=1", "more than once"},
		"list inside a list":       {"POST", "/rest/v1/items", formBody, "a[][b]=2", "not a valid name"},
		"open bracket":             {"POST", "/rest/v1/items", formBody, "a[b=2", "not a valid name"},
		"closed bracket":           {"POST", "/rest/v1/items", formBody, "a]b=2", "not a valid name"},
		"bracket in a bracket":     {"POST", "/rest/v1/items", formBody, "a[b[c]]=2", "not a valid name"},
		"open bracket inside":      {"POST", "/rest/v1/items", formBody, "a[b[c]=2", "not a valid name"},
		"more after a bracket":     {"POST", "/rest/v1/items", formBody, "a[b]cd]=2", "not a valid name"},
		"text after a bracket":     {"POST", "/rest/v1/items", formBody, "a[b]c=2", "not a valid name"},
		"no name":                  {"POST", "/rest/v1/items", formBody, "=2", "not a valid name"},
		"no name before a bracket": {"POST", "/rest/v1/items", formBody, "[a]=2", "not a valid name"},
		"too deep":                 {"POST", "/rest/v1/items", formBody, deep, "too deeply"},
		"too many":                 {"POST", "/rest/v1/items", formBody, strings.Repeat("a[]=1&", maxPairs+1), "more than 1000"},
		"bad escape":               {"GET", "/rest/v1/items?a=%zz", "", "", "not encoded correctly"},
		"not UTF-8":                {"GET", "/rest/v1/items?a=%FF", "", "", "not encoded correctly"},
		"another method":           {"POST", "/rest/v1/items", formBody, "_method=DELETE", "_method is not allowed"},
		"a GET with a body":        {"GET", "/rest/v1/items", jsonBody, `{"a":1}`, "must not have a body"},
		"a DELETE with a body":     {"DELETE", "/rest/v1/items/7", jsonBody, `{"a":1}`, "must not have a body"},
		"a list as body":           {"POST", "/rest/v1/items", jsonBody, `[1]`, "one JSON object"},
		"XML":                      {"POST", "/rest/v1/items", "text/xml", `<a/>`, "must be application/json"},
		"no content type":          {"POST", "/rest/v1/items", "", `{"a":1}`, "must be application/json"},
		"bad connector":            {"GET", "/Rest!/v1/items", "", "", "connector's name"},
	} {
		w.bus.events = nil
		a := w.api(tt[0], tt[1], tt[2], tt[3])
		if a.status != 400 || a.Status != contracts.StatusInvalidArguments || !strings.Contains(a.body, tt[4]) || !a.RetryableWithModification {
			t.Errorf("%s = %d %s, want %q", name, a.status, a.body, tt[4])
		}
		if got, _ := v.take(); len(got) != 0 {
			t.Errorf("%s: sent %q", name, got)
		}
		if name == "bad connector" { // it cannot exist, so nobody may fill the audit log with it
			w.want(name, len(w.bus.events), 0)
		} else if e := w.bus.events; len(e) != 1 || e[0].DenyStatus != contracts.StatusInvalidArguments || !strings.Contains(string(e[0].RedactedArgs), `"path":"/v1/`) || strings.Contains(string(e[0].RedactedArgs), "9000") {
			t.Errorf("%s: audited %+v", name, e)
		}
	}
}

func TestAPIOnlyListedOperations(t *testing.T) {
	v := newVendor(t)
	w := newWorld(t, newShop(t, true))
	w.rest(v, restProfile)
	// The pack allows every tool of this connector, so only the profile and the lockfile say no.
	for request, tool := range map[string]string{
		"POST /rest/v1/payouts": "", "PUT /rest/v1/items": "", "HEAD /rest/v1/items": "", "GET /rest/v1/items/a%2F..%2Fpayouts": "", "GET /rest/v1/items/%2E%2E": "", "GET /rest/v1/items/a%2541": "", "GET /rest/v1/items/a%20b": "", "GET /rest/v1/items/a%0Ab": "", "GET /rest/v1/items/a%3Fb": "", "GET /rest/v1/items/a%23b": "", "GET /rest/v1%2Fitems": "",
		"GET /rest/": "", "GET /none/v1/items": "", "GET /shop/v1/items": "", "GET /rest/base/v1/items": "",
		"POST /rest/v1/new": "new",
	} {
		w.bus.events = nil
		method, address, _ := strings.Cut(request, " ")
		a := w.api(method, address, "", "")
		if method == "HEAD" {
			a.Status = contracts.DenyStatus(a.header.Get("Ztg-Status"))
		}
		if a.status != 403 || a.Status != contracts.StatusPolicyDenied {
			t.Errorf("%s = %d %s", request, a.status, a.body)
		}
		if strings.Contains(a.body, "retry_after") {
			t.Errorf("%s: it makes no sense to wait: %s", request, a.body)
		}
		if method != "HEAD" && strings.Contains(a.body, "none of the connector's operations") != (tool == "") {
			t.Errorf("%s: %s", request, a.body)
		}
		if got, _ := v.take(); len(got) != 0 {
			t.Errorf("%s was sent: %q", request, got)
		}
		if tool == "" {
			tool = unlistedRoute
		}
		if len(w.bus.events) != 1 || w.bus.events[0].Tool != tool || w.bus.events[0].Decision != contracts.EffectDeny {
			t.Errorf("%s: audited %+v", request, w.bus.events)
		}
	}
	for _, rest := range []string{"password=hunter2", strings.Repeat("x", 600)} {
		w.bus.events = nil
		w.api("POST", "/rest/v1/payouts/"+rest, "", "")
		if args := string(w.bus.events[0].RedactedArgs); !strings.Contains(args, `"method":"POST"`) || !strings.Contains(args, "/v1/payouts/") || len(args) > 600 || strings.Contains(args, "hunter2") {
			t.Errorf("audited %s", args)
		}
	}

	// An operation that moved must be approved again, and one that is gone is gone.
	for _, change := range []struct {
		old, new string
		want     map[string]int
	}{
		{"{tool: list, method: GET, path: /v1/items,", "{tool: list, method: GET, path: /v1/things,", map[string]int{"GET /rest/v1/things": 403, "GET /rest/v1/items": 403, "POST /rest/v1/items": 200}},
		{"{tool: create, method: POST, path: /v1/items,", "{tool: other, method: POST, path: /v1/items,", map[string]int{"GET /rest/v1/items": 200, "POST /rest/v1/items": 403}},
	} {
		approved := w.connectors[len(w.connectors)-1].Tools
		w.rest(v, strings.Replace(restProfile, change.old, change.new, 1))
		w.connectors[len(w.connectors)-1].Tools = approved
		w.publish()
		for request, want := range change.want {
			method, address, _ := strings.Cut(request, " ")
			if a := w.api(method, address, "", ""); a.status != want {
				t.Errorf("%s after %s = %d %s", request, change.new, a.status, a.body)
			}
		}
		w.rest(v, restProfile)
	}
}

func TestAPIKeys(t *testing.T) {
	v := newVendor(t)
	w := newWorld(t)
	secret := ""
	w.Secrets = resolver(func() ([]byte, error) { return []byte(secret), nil })
	w.rest(v, restProfile)
	for name, tt := range map[string]struct {
		auth, secret string
		want         map[string]string // nil if the call must not go out
		hidden       string
		shown        string
	}{
		"bearer":              {"{scheme: bearer}", "key-canary-1", map[string]string{"Authorization": "Bearer key-canary-1"}, "key-canary-1", "key"},
		"none given":          {"{}", "key-canary-1", map[string]string{"Authorization": "Bearer key-canary-1"}, "key-canary-1", "key"},
		"basic":               {"{scheme: basic}", "AC12345678:token-canary:x", map[string]string{"Authorization": "Basic " + b64("AC12345678:token-canary:x")}, "token-canary:x", "AC12345678"},
		"basic, encoded":      {"{scheme: basic}", "AC12345678:token-canary", map[string]string{"Authorization": "Basic " + b64("AC12345678:token-canary")}, b64("AC12345678:token-canary"), "token"},
		"basic, key as user":  {"{scheme: basic}", "key-canary-1:", map[string]string{"Authorization": "Basic " + b64("key-canary-1:")}, "key-canary-1", ":"},
		"basic, short word":   {"{scheme: basic}", "key-canary-1:x", map[string]string{"Authorization": "Basic " + b64("key-canary-1:x")}, "key-canary-1", "x"},
		"basic without colon": {"{scheme: basic}", "canary", nil, "", ""},
		"basic without user":  {"{scheme: basic}", ":canary", nil, "", ""},
		"one header":          {"{scheme: headers, headers: [X-Api-Key]}", "key:canary-1", map[string]string{"X-Api-Key": "key:canary-1", "Authorization": ""}, "key:canary-1", "canary-0"},
		"two headers":         {"{scheme: headers, headers: [X-Id, X-Secret]}", "PK12345678:secret:canary", map[string]string{"X-Id": "PK12345678", "X-Secret": "secret:canary", "Authorization": ""}, "secret:canary", "PK12345678"},
		"a header too few":    {"{scheme: headers, headers: [X-Id, X-Secret]}", "canary", nil, "", ""},
		"an empty part":       {"{scheme: headers, headers: [X-Id, X-Secret]}", "canary:", nil, "", ""},
		"a line break":        {"{scheme: bearer}", "canary\r\nX-A: b", nil, "", ""},
	} {
		v.take()
		secret = tt.secret
		w.rest(v, strings.Replace(restProfile, "{scheme: bearer}", tt.auth, 1))
		say := ""
		v.answer = func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Content-Type", "text/plain")
			rw.Header().Set("Request-Id", say)
			_, _ = io.WriteString(rw, "you are "+say)
		}
		if tt.want == nil {
			a := w.api("POST", "/rest/v1/items", "", "")
			got, _ := v.take()
			w.want(name, []any{a.status >= 500, len(got), w.bus.last()}, []any{true, 0, "RELEASED"})
			continue
		}
		say = strings.ReplaceAll(tt.shown, "canary", "c")
		a := w.api("POST", "/rest/v1/items", "", "")
		_, header := v.take()
		for key, value := range tt.want {
			w.want(name+" "+key, header.Get(key), value)
		}
		w.want(name+": a harmless answer", []any{a.status, a.body}, []any{200, "you are " + say})
		// The key in the body, and then only in a header.
		say = tt.hidden
		a = w.api("POST", "/rest/v1/items", "", "")
		w.want(name+": the key in the answer", []any{a.status, a.Status, w.bus.last(), strings.Contains(a.body, tt.hidden), a.header.Get("Request-Id")}, []any{200, "ANSWER_WITHHELD", "COMMITTED", false, ""})
		v.answer = func(rw http.ResponseWriter, _ *http.Request) { rw.Header().Set("Request-Id", tt.hidden) }
		w.want(name+": the key in a header", w.api("POST", "/rest/v1/items", "", "").Status, "ANSWER_WITHHELD")
	}
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

type resolver func() ([]byte, error)

func (f resolver) Resolve(context.Context, contracts.TenantID, contracts.SecretRef) ([]byte, error) {
	return f()
}

func TestAPIOutcomes(t *testing.T) {
	plain := func(status int) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", "https://evil.example")
			w.Header().Set("Set-Cookie", "a=b")
			w.Header().Set("Www-Authenticate", "Basic")
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.Header().Set("Retry-After", "7")
			w.WriteHeader(status)
			_, _ = io.WriteString(w, "said")
		}
	}
	for name, tt := range map[string]struct {
		answer http.HandlerFunc
		state  string
		status int
		own    contracts.DenyStatus
		read   contracts.DenyStatus
	}{
		"200":       {plain(200), "COMMITTED", 200, "", ""},
		"201":       {plain(201), "COMMITTED", 201, "", ""},
		"202":       {plain(202), "COMMITTED", 202, "", ""},
		"400":       {plain(400), "RELEASED", 400, "", ""},
		"401":       {plain(401), "RELEASED", 503, "SECRET_UNAVAILABLE", "SECRET_UNAVAILABLE"},
		"403":       {plain(403), "RELEASED", 403, "", ""},
		"404":       {plain(404), "RELEASED", 404, "", ""},
		"422":       {plain(422), "RELEASED", 422, "", ""},
		"429":       {plain(429), "RELEASED", 429, "", ""},
		"402":       {plain(402), "IN_DOUBT", 402, "", ""},
		"408":       {plain(408), "IN_DOUBT", 408, "", ""},
		"409":       {plain(409), "IN_DOUBT", 409, "", ""},
		"500":       {plain(500), "IN_DOUBT", 500, "", ""},
		"503":       {plain(503), "IN_DOUBT", 503, "", ""},
		"301":       {plain(301), "IN_DOUBT", 502, "OUTCOME_UNKNOWN", "UPSTREAM_UNAVAILABLE"},
		"307":       {plain(307), "IN_DOUBT", 502, "OUTCOME_UNKNOWN", "UPSTREAM_UNAVAILABLE"},
		"hangs up":  {func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }, "IN_DOUBT", 502, "OUTCOME_UNKNOWN", "UPSTREAM_UNAVAILABLE"},
		"too large": {func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(make([]byte, maxAnswer+1)) }, "IN_DOUBT", 502, "OUTCOME_UNKNOWN", "UPSTREAM_UNAVAILABLE"},
		"breaks off": {func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "10")
			_, _ = io.WriteString(w, "said")
		}, "IN_DOUBT", 502, "OUTCOME_UNKNOWN", "UPSTREAM_UNAVAILABLE"},
		"too slow": {func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }, "IN_DOUBT", 502, "OUTCOME_UNKNOWN", "UPSTREAM_UNAVAILABLE"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			v := newVendor(t)
			v.answer = tt.answer
			w := newWorld(t)
			w.Engine.CallTimeout = time.Second
			w.rest(v, restProfile)
			a := w.api("POST", "/rest/v1/items", jsonBody, `{"a":"private"}`)
			got, _ := v.take()
			w.want("write", []any{a.status, a.Status, w.bus.last(), len(got)}, []any{tt.status, tt.own, tt.state, 1})
			for _, header := range []string{"Location", "Set-Cookie", "Www-Authenticate", "Access-Control-Allow-Origin"} {
				w.want(header, a.header.Get(header), "")
			}
			if tt.own == "" {
				w.want("passed on", []any{a.body, a.header.Get("Retry-After")}, []any{"said", "7"})
			}
			w.want("read", w.api("GET", "/rest/v1/items", "", "").Status, tt.read)
			if strings.Contains(w.log.String(), "private") || strings.Contains(w.log.String(), "/v1/items") {
				t.Errorf("the log shows arguments: %s", w.log.String())
			}
		})
	}

	v := newVendor(t)
	w := newWorld(t)
	w.rest(v, restProfile)
	w.secrets.err = errors.New("vault is closed")
	a := w.api("POST", "/rest/v1/items", "", "")
	w.want("no key", []any{a.status, a.Status, w.bus.last()}, []any{503, "SECRET_UNAVAILABLE", "RELEASED"})
	w.secrets.err = nil
	w.Client.Transport = NewClient(false).Transport
	a = w.api("POST", "/rest/v1/items", "", "")
	w.want("private address", []any{a.status, a.Status, w.bus.last()}, []any{502, "UPSTREAM_UNAVAILABLE", "RELEASED"})
	w.Client.Transport = NewClient(true).Transport
	v.Close()
	a = w.api("DELETE", "/rest/v1/items/7?q=private", "", "")
	w.want("server gone", []any{a.status, a.Status, w.bus.last()}, []any{502, "UPSTREAM_UNAVAILABLE", "RELEASED"})
	if strings.Contains(w.log.String(), "private?") || strings.Contains(w.log.String(), "q=") {
		t.Errorf("the log shows arguments: %s", w.log.String())
	}
}

// TestAPIChecksAnswers covers a vendor that refuses a call, but may still make it later.
func TestAPIChecksAnswers(t *testing.T) {
	profile := strings.Replace(restProfile, "path: /v1/items, action_class: write}", "path: /v1/items, action_class: write, answer: {done: {object: refund}, held: {error.code: approval_required}}}", 1)
	for name, tt := range map[string]struct {
		status      int
		body, state string
	}{
		"done":               {200, `{"object":"refund"}`, "COMMITTED"},
		"waits for a person": {200, `{"object":"approval_request"}`, "IN_DOUBT"},
		"accepted only":      {202, ``, "IN_DOUBT"},
		"a list":             {200, `[{"object":"refund"}]`, "IN_DOUBT"},
		"cut off":            {200, `{"object":"refund"`, "IN_DOUBT"},
		"refused":            {400, `{"error":{"code":"parameter_unknown"}}`, "RELEASED"},
		"refused, no JSON":   {404, `gone`, "RELEASED"},
		"held with 400":      {400, `{"error":{"code":"approval_required"}}`, "IN_DOUBT"},
		"held with 401":      {401, `{"error":{"code":"approval_required"}}`, "IN_DOUBT"},
		"held with 403":      {403, `{"error":{"code":"approval_required"}}`, "IN_DOUBT"},
		"fails":              {500, `{"object":"refund"}`, "IN_DOUBT"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			v := newVendor(t)
			v.answer = func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tt.status)
				_, _ = io.WriteString(w, tt.body)
			}
			w := newWorld(t)
			w.rest(v, profile)
			w.api("POST", "/rest/v1/items", jsonBody, `{"a":1}`)
			w.want("state", w.bus.last(), tt.state)
		})
	}
}

func TestAPIIdempotencyKey(t *testing.T) {
	v := newVendor(t)
	w := newWorld(t)
	var header []string
	use := func(how string) {
		if header = nil; strings.Contains(how, "header") {
			header = []string{"Idempotency-Key", "mine"} // from the agent, which has no say
		}
		w.rest(v, strings.Replace(restProfile, "{strategy: none}", how, 1))
	}
	check := func(what, method, address, kind, body, want string) {
		t.Helper()
		w.bus.events = nil
		if a := w.api(method, address, kind, body, header...); a.status != 200 {
			t.Fatalf("%s = %d %s", what, a.status, a.body)
		}
		got, sent := v.take()
		key := engine.IdempotencyKey(w.bus.events[0].Reservation.ID)
		w.want(what, strings.ReplaceAll(got[0]+" | "+sent.Get("Idempotency-Key"), key, "KEY"), want)
	}
	use("{strategy: header, name: Idempotency-Key}")
	check("header", "POST", "/rest/v1/items", jsonBody, `{"a":1}`, `POST /base/v1/items {"a":1} | KEY`)
	check("header on a delete", "DELETE", "/rest/v1/items/7", "", "", `DELETE /base/v1/items/7 | KEY`)
	use("{strategy: header, name: Idempotency-Key, retry_safe: true}")
	check("safe header", "POST", "/rest/v1/items", "", "", `POST /base/v1/items | KEY`)
	use("{strategy: body_field, name: ref}")
	check("JSON", "POST", "/rest/v1/items", jsonBody, `{"a":1}`, `POST /base/v1/items {"a":1,"ref":"KEY"} | `)
	check("JSON with one", "POST", "/rest/v1/items", jsonBody, `{"a":1,"Ref":"mine"}`, `POST /base/v1/items {"a":1,"ref":"KEY"} | `)
	check("form", "POST", "/rest/v1/items", formBody, `a=1`, `POST /base/v1/items a=1&ref=KEY | `)
	check("form with one", "POST", "/rest/v1/items", formBody, `REF[x]=mine&a=1`, `POST /base/v1/items a=1&ref=KEY | `)
	check("no body", "POST", "/rest/v1/items", "", "", `POST /base/v1/items {"ref":"KEY"} | `)
	check("delete", "DELETE", "/rest/v1/items/7", "", "", `DELETE /base/v1/items/7 | `)
	use("{strategy: none}")
	check("none", "POST", "/rest/v1/items", jsonBody, `{"a":1}`, `POST /base/v1/items {"a":1} | `)
}

// TestAPINeverRepeats uses a server that takes a request on a connection that was used before,
// and hangs up. Go would send it again by itself if it has an Idempotency-Key.
func TestAPINeverRepeats(t *testing.T) {
	for _, safe := range []bool{false, true} {
		for _, method := range []string{"POST", "DELETE"} {
			for _, body := range []string{"", `{"a":1}`} {
				l, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				var mu sync.Mutex
				writes := 0
				srv := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					_, _ = io.Copy(io.Discard, r.Body)
					if r.Method == "GET" {
						return
					}
					mu.Lock()
					writes++
					mu.Unlock()
					if c, _, err := http.NewResponseController(w).Hijack(); err == nil {
						_ = c.Close()
					}
				})}
				go func() { _ = srv.Serve(l) }()
				w := newWorld(t)
				w.rest(&vendor{Server: &httptest.Server{URL: "http://" + l.Addr().String()}}, strings.Replace(restProfile, "{strategy: none}", fmt.Sprintf("{strategy: header, name: Idempotency-Key, retry_safe: %t}", safe), 1))
				w.want("read", w.api("GET", "/rest/v1/items", "", "").status, 200) // opens the connection
				address := "/rest/v1/items"
				if method == "DELETE" {
					if address += "/7"; body != "" {
						_ = srv.Close()
						continue // refused
					}
				}
				a := w.api(method, address, jsonBody, body)
				w.want("answer", []any{a.Status, w.bus.last()}, []any{"OUTCOME_UNKNOWN", "IN_DOUBT"})
				mu.Lock()
				if !safe && writes != 1 || safe && writes < 2 { // else this test proves nothing
					t.Errorf("%s %q with retry_safe %t was sent %d times", method, body, safe, writes)
				}
				mu.Unlock()
				_ = srv.Close()
			}
		}
	}
}

func TestAPIDenials(t *testing.T) {
	v := newVendor(t)
	w := newWorld(t)
	w.rest(v, restProfile)
	w.want("another token", w.api("GET", "/rest/v1/items", "", "", "Authorization", "Bearer x").status, 401)
	w.want("another site", w.api("POST", "/rest/v1/items", "", "", "Origin", "https://evil.example").status, 403)
	w.want("too large", w.api("POST", "/rest/v1/items", jsonBody, strings.Repeat(" ", maxRequest+1)).status, 413)

	w.MaxCalls = 0
	a := w.api("GET", "/rest/v1/items", "", "")
	w.want("too many", []any{a.status, a.Status, a.header.Get("Retry-After")}, []any{429, "TOO_MANY_CALLS", "1"})
	w.MaxCalls = 5

	w.Engine.Revocations.Load(w.tenant, map[string]engine.Switch{"tenant": {On: true, Version: 1}})
	a = w.api("GET", "/rest/v1/items", "", "")
	w.want("switched off", []any{a.status, a.Status}, []any{403, "AGENT_REVOKED"})
	if got, _ := v.take(); len(got) != 0 {
		t.Errorf("sent %q", got)
	}
}

// TestAPIStopsWaiting is about calls that wait for a person when the runtime stops, or when their
// client leaves.
func TestAPIStopsWaiting(t *testing.T) {
	v := newVendor(t)
	w := newWorld(t)
	w.rest(v, restProfile)
	w.Engine.Hold = 200 * time.Millisecond
	a := w.api("POST", "/rest/v1/ask", "", "")
	w.want("nobody answers", []any{a.status, a.Status, a.header.Get("Retry-After") != "", a.ApprovalID.IsZero()}, []any{403, "PENDING_APPROVAL", true, false})

	w.Engine.Hold = time.Minute
	waits := func() bool {
		w.bus.mu.Lock()
		defer w.bus.mu.Unlock()
		return len(w.bus.events) > 0
	}
	for _, how := range []string{"client", "runtime"} {
		w.bus.events = nil
		ctx, leave := context.WithCancel(t.Context())
		done := make(chan answered)
		go func() { a, _ := w.send(ctx, "POST", "/rest/v1/ask", "", ""); done <- a }()
		for end := time.Now().Add(5 * time.Second); !waits() && time.Now().Before(end); time.Sleep(time.Millisecond) {
		}
		if how == "client" {
			leave()
		} else {
			w.Stop()
		}
		select {
		case a := <-done:
			if how == "runtime" {
				w.want("a runtime that stops", []any{a.status, a.Status}, []any{403, "PENDING_APPROVAL"})
			}
		case <-time.After(5 * time.Second):
			t.Errorf("%s: the call still waits", how)
		}
		leave()
		ended := make(chan struct{})
		go func() { w.Wait(); close(ended) }()
		select {
		case <-ended:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: the call goes on", how)
		}
	}
	if got, _ := v.take(); len(got) != 0 {
		t.Errorf("sent %q", got)
	}
}

// TestAPIProfileChangesMidway publishes a profile that reads the same request in another way, after
// the request was taken apart with the old one.
func TestAPIProfileChangesMidway(t *testing.T) {
	for name, tt := range map[string]struct {
		old, new, method, address, header string
		after                             int // the status once the new profile reads the request
	}{
		"another name":        {"{item}", "{id}", "DELETE", "/rest/v1/items/7", "", 200},
		"header not sent":     {"X-Version: send", "X-Version: drop", "GET", "/rest/v1/items", "X-Version", 200},
		"header not allowed":  {", X-Client-Stats: drop", "", "GET", "/rest/v1/items", "X-Client-Stats", 400},
		"field in the body":   {"query: [dry]", "query: []", "PATCH", "/rest/v1/items/7?dry=1", "", 400},
		"nothing that counts": {"name: rest", "name: rest-2", "PATCH", "/rest/v1/items/7?dry=1", "X-Version", 200},
	} {
		v := newVendor(t)
		w := newWorld(t)
		w.rest(v, restProfile)
		current := w.Engine.Policy
		old, err := current(w.tenant)
		if err != nil {
			t.Fatal(err)
		}
		w.rest(v, strings.ReplaceAll(restProfile, tt.old, tt.new))
		var header []string
		if tt.header != "" {
			header = []string{tt.header, "1"}
		}
		for late, want := range []int{tt.after, tt.after, 403} { // it is asked for the token, for the route and by the engine
			if late == 2 && name == "nothing that counts" {
				want = 200
			}
			calls := 0
			w.Engine.Policy = func(id contracts.TenantID) (*policy.Compiled, error) {
				if calls++; calls <= late {
					return old, nil
				}
				return current(id)
			}
			a := w.api(tt.method, tt.address, "", "", header...)
			if got, _ := v.take(); a.status != want || (len(got) == 1) != (want == 200) {
				t.Errorf("%s: new after %d calls = %d %s, sent %q, want %d", name, late, a.status, a.body, got, want)
			}
		}
	}
}

// TestAPIStatuses makes sure that no client takes a stopped call for a success, or gives up its
// token.
func TestAPIStatuses(t *testing.T) {
	for status, want := range map[contracts.DenyStatus]int{
		contracts.StatusPolicyDenied: 403, contracts.StatusRuleEvalError: 403, contracts.StatusAgentRevoked: 403, contracts.StatusQuotaExceeded: 403, contracts.StatusPendingApproval: 403,
		contracts.StatusApprovalDenied: 403, contracts.StatusApprovalExpired: 403, contracts.StatusInDoubtConflict: 409, contracts.StatusCallInProgress: 409, contracts.StatusInvalidArguments: 400,
		contracts.StatusTooManyCalls: 429, contracts.StatusUpstreamUnavailable: 502, contracts.StatusOutcomeUnknown: 502, contracts.StatusInternalError: 500,
		contracts.StatusPolicyUnavailable: 503, contracts.StatusCoordUnavailable: 503, contracts.StatusAuditUnavailable: 503, contracts.StatusSecretUnavailable: 503, "SOMETHING_NEW": 503,
	} {
		if got := httpStatus(status); got != want {
			t.Errorf("%s = %d, want %d", status, got, want)
		}
	}
}
