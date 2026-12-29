package policy

import (
	"encoding/json"
	"strings"
	"testing"
)

func routes(t *testing.T, lines ...string) *Profile {
	t.Helper()
	text := "version: 1\nname: p\nkind: openapi\nidempotency: {strategy: none}\noperations:\n"
	for _, line := range lines {
		tool, route, _ := strings.Cut(line, ": ")
		method, path, _ := strings.Cut(route, " ")
		class := ActionWrite
		if method == "GET" {
			class = ActionRead
		}
		text += "  - {tool: " + tool + ", method: " + method + ", path: " + quote(path) + ", action_class: " + class + "}\n"
	}
	p, err := ParseProfile([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestMatch(t *testing.T) {
	p := routes(t,
		"list: GET /v1/orders", "get: GET /v1/orders/{id}", "open: GET /v1/orders/open", "create: POST /v1/orders", "cancel: DELETE /v1/orders/{id}",
		"text: GET /v1/{account}/texts/{sid}.json", "slash: GET /v1/things/", "root: GET /", "by: GET /v1/orders:by_id",
		"left: GET /x/{a}/c", "right: GET /x/b/{d}", "both: GET /y/{a}/{b}", "one: GET /y/{a}/b",
		"pre: GET /z/{a}.json", "post: GET /z/v1{a}", "wide: GET /w/{a}", "narrow: GET /w/v1{a}",
	)
	for request, want := range map[string]string{
		"GET /v1/orders":             `list {} /v1/orders`,
		"POST /v1/orders":            `create {} /v1/orders`,
		"GET /v1/orders/7":           `get {"id":"7"} /v1/orders/7`,
		"DELETE /v1/orders/7":        `cancel {"id":"7"} /v1/orders/7`,
		"GET /v1/orders/open":        `open {} /v1/orders/open`,
		"GET /v1/orders/%6Fpen":      `open {} /v1/orders/open`,
		"GET /v1/orders/a@b.c":       `get {"id":"a@b.c"} /v1/orders/a@b.c`,
		"GET /v1/orders/%C3%A9":      `get {"id":"é"} /v1/orders/%C3%A9`,
		"GET /v1/AC1/texts/SM1.json": `text {"account":"AC1","sid":"SM1"} /v1/AC1/texts/SM1.json`,
		"GET /v1/things/":            `slash {} /v1/things/`,
		"GET /":                      `root {} /`,
		"GET /v1/orders:by_id":       `by {} /v1/orders:by_id`,
		"GET /y/1/b":                 `one {"a":"1"} /y/1/b`,
		"GET /w/v1a":                 `narrow {"a":"a"} /w/v1a`,
		"GET /w/a":                   `wide {"a":"a"} /w/a`,
		"GET /x/a/c":                 `left {"a":"a"} /x/a/c`,

		"GET /x/b/c":                "", // both left and right
		"GET /z/v1a.json":           "", // both pre and post, and neither is closer
		"PUT /v1/orders":            "",
		"get /v1/orders":            "",
		"HEAD /v1/orders":           "",
		"GET /V1/orders":            "",
		"GET /v1/orders/":           "",
		"GET /v1/things":            "",
		"GET /v1/orders/7/items":    "",
		"GET /v1//orders":           "",
		"GET v1/orders":             "",
		"GET ":                      "",
		"GET /v1/orders/..":         "",
		"GET /v1/orders/%2E%2e":     "",
		"GET /v1/orders/.":          "",
		"GET /v1/orders/a%2Fb":      "",
		"GET /v1/orders/a%5Cb":      "",
		"GET /v1/orders/a%252Fb":    "",
		"GET /v1/orders/a%3Fb":      "",
		"GET /v1/orders/a%23b":      "",
		"GET /v1/orders/a;b":        "",
		"GET /v1/orders/a%00":       "",
		"GET /v1/orders/a%0Ab":      "",
		"GET /v1/orders/a%25b":      "",
		"GET /v1/orders/a%7Fb":      "",
		"GET /v1/orders/a%C2%85b":   "",
		"GET /v1/orders/a%20b":      "",
		"GET /v1/orders/7%20":       "",
		"GET /v1/orders/%097":       "",
		"GET /v1/orders/7%C2%A0":    "", // a space that does not break
		"GET /v1/orders/7%E2%80%8B": "", // a space without width
		"GET /v1/orders/open%0A":    "",
		"GET /v1/orders/%FF":        "",
		"GET /v1/orders/%zz":        "",
		"GET /v1/AC1/texts/.json":   "",
		"GET /v1/AC1/texts/SM1.xml": "",
	} {
		method, path, _ := strings.Cut(request, " ")
		got := ""
		if op, params, clean := p.Match(method, path); op != nil {
			data, err := json.Marshal(params)
			if err != nil {
				t.Fatal(err)
			}
			got = op.Tool + " " + string(data) + " " + clean
		}
		if got != want {
			t.Errorf("%s = %q, want %q", request, got, want)
		}
	}
	if op, _, _ := (*Profile)(nil).Match("GET", "/"); op != nil {
		t.Error("a connector without a profile has an operation")
	}
}

// TestPathPatterns keeps a parameter from naming another endpoint of the vendor.
func TestPathPatterns(t *testing.T) {
	p, err := ParseProfile([]byte(`version: 1
name: p
kind: openapi
idempotency: {strategy: none}
operations:
  - {tool: get, method: GET, path: "/v1/{account}/orders/{id}.json", params: {id: 'or_[a-z0-9]+|x'}, action_class: read}
  - {tool: any, method: GET, path: "/v1/{account}/orders/all.json", action_class: read}
`))
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{
		"/v1/a/orders/or_1.json": "get", "/v1/a/orders/x.json": "get", "/v1/a/orders/%6Fr_1.json": "get", "/v1/a/orders/all.json": "any",
		"/v1/a/orders/search.json": "", "/v1/a/orders/or_.json": "", "/v1/a/orders/or_1-.json": "", "/v1/a/orders/zor_1.json": "", "/v1/a/orders/xx.json": "", "/v1/a/orders/OR_1.json": "",
	} {
		got := ""
		if op, _, _ := p.Match("GET", path); op != nil {
			got = op.Tool
		}
		if got != want {
			t.Errorf("%s = %q, want %q", path, got, want)
		}
	}
}

func TestParseRoute(t *testing.T) {
	for _, path := range []string{
		"", "a", "a/b", "/a//b", "/a/../b", "/./a", "/a?b=c", "/a#b", "/a%2Fb", `/a\b`, "/a;b", "/a b", "/a\n",
		"/{", "/}", "/{}", "/{a", "/a}", "/{a}{b}", "/{a}/{a}", "/{{a}}", "/{a}}", "/}{a}",
	} {
		if route, err := parseRoute(path); err == nil {
			t.Errorf("%q = %+v, want an error", path, route)
		}
	}
}
