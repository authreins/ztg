package proxy

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/authreins/ztg/internal/policy"
)

const (
	// maxPairs and maxNesting bound the work for one query or form.
	maxPairs   = 1000
	maxNesting = 8
)

// pair is one name and value of a query or a form.
type pair struct{ name, value string }

// root is the argument that a name such as "metadata[order]" belongs to.
func (p pair) root() string {
	root, _, _ := strings.Cut(p.name, "[")
	return root
}

// apiRequest is a call of a REST API, taken apart. The request that goes out is put together
// from these parts alone, so it cannot say anything that the rules have not seen.
type apiRequest struct {
	profile *policy.Profile
	op      *policy.Operation
	// path is escaped.
	path   string
	params map[string]any
	// headers are the vendor's own ones, by the names in the profile.
	headers map[string]any
	query   []pair
	// The body is a form or JSON. Both are nil without one.
	form   []pair
	json   map[string]any
	accept string
}

// parseAPIRequest takes a request apart. Its errors are for the agent.
func parseAPIRequest(r *http.Request, body []byte, profile *policy.Profile, op *policy.Operation, params map[string]any, path string) (*apiRequest, error) {
	in := &apiRequest{profile: profile, op: op, path: path, params: params, accept: r.Header.Get("Accept")}
	var err error
	if in.headers, err = vendorHeaders(r.Header, profile, nil); err != nil {
		return nil, err
	}
	if len(r.Trailer) > 0 {
		return nil, errors.New("ZTG does not pass on headers after the body")
	}
	if in.query, err = parsePairs(r.URL.RawQuery); err != nil {
		return nil, fmt.Errorf("the query: %w", err)
	}
	if len(body) == 0 {
		return in, nil
	}
	if !op.HasBody() {
		// shortcut: some vendors want a body in a DELETE, revisit when someone needs one.
		return nil, fmt.Errorf("a %s request must not have a body; its fields belong in the query", op.Method)
	}
	switch kind, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); kind {
	case "application/json":
		in.json, err = policy.ParseArgs(body)
	case "application/x-www-form-urlencoded":
		in.form, err = parsePairs(string(body))
	default:
		return nil, errors.New("the body must be application/json or application/x-www-form-urlencoded")
	}
	if err != nil {
		return nil, fmt.Errorf("the body: %w", err)
	}
	return in, nil
}

// isMCPHeader is for the headers that MCP itself defines.
func isMCPHeader(name string) bool { return strings.HasPrefix(strings.ToLower(name), "mcp-") }

// vendorHeaders returns the headers that the profile passes on. It refuses any other one that ZTG
// does not know, because the call would mean something else without it: a refund with
// Stripe-Account is for another account. The error does not repeat the value, which may be a key.
func vendorHeaders(all http.Header, p *policy.Profile, known func(string) bool) (map[string]any, error) {
	send := map[string]any{}
	for _, name := range slices.Sorted(maps.Keys(all)) {
		if policy.TransportHeader(name) || known != nil && known(name) || p != nil && p.ReplacesHeader(name) {
			continue
		}
		var as string
		var use policy.HeaderUse
		if p != nil {
			as, use = p.Header(name)
		}
		switch values := all[name]; {
		case use == policy.HeaderDrop:
		case use != policy.HeaderSend:
			return nil, fmt.Errorf("the header %.100q is not allowed; the call would mean something else without it, so ZTG does not leave it out", name)
		case len(values) != 1 || !utf8.ValidString(values[0]):
			return nil, fmt.Errorf("the header %.100q must have one value, as text", name)
		default:
			send[as] = values[0]
		}
	}
	return send, nil
}

// args are the vendor's headers and the parameters of the path, the query and the body together,
// as the rules see them. The same name may come only once, and case does not matter for that:
// some servers ignore it. A name must also be where the vendor looks for it. If it were anywhere
// else, the rules would take it into account, but the vendor would not.
func (in *apiRequest) args() (map[string]any, error) {
	query, err := nest(in.query)
	if err != nil {
		return nil, fmt.Errorf("the query: %w", err)
	}
	form, err := nest(in.form)
	if err != nil {
		return nil, fmt.Errorf("the body: %w", err)
	}
	for name := range query {
		if in.op.HasBody() && !slices.Contains(in.op.Query, name) {
			return nil, fmt.Errorf("%.100q belongs in the body and not in the query", name)
		}
	}
	all := maps.Clone(in.headers)
	for i, part := range []map[string]any{in.params, query, form, in.json} {
		for name, value := range part {
			header, _ := in.profile.Header(name)
			_, twice := all[name]
			switch {
			case strings.EqualFold(name, "_method"):
				return nil, errors.New("_method is not allowed, because some servers take it for another method")
			case header != "":
				return nil, fmt.Errorf("%.100q must be a header", name)
			case i > 1 && in.op.InQuery(name):
				return nil, fmt.Errorf("%.100q belongs in the query and not in the body", name)
			case twice:
				return nil, fmt.Errorf("%.100q is there more than once", name)
			}
			all[name] = value
		}
	}
	return all, policy.CheckNoTwins(all)
}

func parsePairs(text string) ([]pair, error) {
	var pairs []pair
	for part := range strings.SplitSeq(text, "&") {
		if part == "" {
			continue
		}
		if len(pairs) == maxPairs {
			return nil, fmt.Errorf("it has more than %d values", maxPairs)
		}
		name, value, _ := strings.Cut(part, "=")
		name, err1 := url.QueryUnescape(name)
		value, err2 := url.QueryUnescape(value)
		if err1 != nil || err2 != nil || !utf8.ValidString(name) || !utf8.ValidString(value) {
			return nil, errors.New("it is not encoded correctly")
		}
		pairs = append(pairs, pair{name, value})
	}
	return pairs, nil
}

func encodePairs(pairs []pair) string {
	parts := make([]string, 0, len(pairs))
	for _, p := range pairs {
		parts = append(parts, url.QueryEscape(p.name)+"="+url.QueryEscape(p.value))
	}
	return strings.Join(parts, "&")
}

// nest reads names such as "metadata[order]" as fields of an object, and "items[]" as a list.
func nest(pairs []pair) (map[string]any, error) {
	all := map[string]any{}
	for _, p := range pairs {
		if err := insert(all, p); err != nil {
			return nil, err
		}
	}
	return all, nil
}

func insert(into map[string]any, p pair) error {
	keys := []string{p.root()}
	for rest := p.name[len(keys[0]):]; rest != ""; {
		key, after, closed := strings.Cut(rest[1:], "]")
		if !closed || strings.Contains(key, "[") || after != "" && after[0] != '[' {
			return fmt.Errorf("%.100q is not a valid name", p.name)
		}
		keys, rest = append(keys, key), after
	}
	last := len(keys) - 1
	list := last > 0 && keys[last] == ""
	if list {
		last--
	}
	if last >= maxNesting {
		return fmt.Errorf("%.100q is nested too deeply", p.name)
	}
	for i, key := range keys[:last+1] {
		old, there := into[key]
		switch {
		case key == "" || i == 0 && strings.Contains(key, "]"):
			return fmt.Errorf("%.100q is not a valid name", p.name)
		case i < last:
			next, isObject := old.(map[string]any)
			if there && !isObject {
				return fmt.Errorf("%.100q is there more than once", p.name)
			}
			if !there {
				next = map[string]any{}
				into[key] = next
			}
			into = next
		default:
			values, isList := old.([]any)
			if there && (!list || !isList) {
				return fmt.Errorf("%.100q is there more than once; for a list, write %.100q", p.name, p.name+"[]")
			}
			if list {
				into[key] = append(values, p.value)
			} else {
				into[key] = p.value
			}
		}
	}
	return nil
}

// build puts the request together. key identifies the call, and is "" if it has none.
func (in *apiRequest) build(ctx context.Context, conn *policy.Connector, secret []byte, key string) (*http.Request, error) {
	how := conn.Profile.Idempotency
	form, fields := in.form, in.json
	if key != "" && how.Strategy == "body_field" && in.op.HasBody() {
		// A key from the agent is replaced, because it would let a repeated call pass as new.
		form = without(form, how.Name)
		if in.form != nil {
			form = append(form, pair{how.Name, key})
		} else {
			fields = map[string]any{how.Name: key}
			for name, value := range in.json {
				if !strings.EqualFold(name, how.Name) {
					fields[name] = value
				}
			}
		}
	}
	var body io.Reader
	contentType := ""
	if fields != nil {
		data, err := json.Marshal(fields)
		if err != nil {
			return nil, err
		}
		body, contentType = bytes.NewReader(data), "application/json"
	} else if in.form != nil {
		body, contentType = strings.NewReader(encodePairs(form)), "application/x-www-form-urlencoded"
	}
	address := strings.TrimRight(conn.BaseURL, "/") + in.path
	if len(in.query) > 0 {
		address += "?" + encodePairs(in.query)
	}
	r, err := http.NewRequestWithContext(ctx, in.op.Method, address, body)
	if err != nil {
		return nil, errors.New("the connector's address is not valid") // the cause quotes the arguments
	}
	r.Header.Set("User-Agent", "ztg")
	if in.accept != "" {
		r.Header.Set("Accept", in.accept)
	}
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	for name, value := range in.headers {
		r.Header.Set(name, value.(string))
	}
	if key != "" && how.Strategy == "header" {
		if how.RetrySafe {
			r.Header.Set(how.Name, key)
		} else {
			// Go repeats a request by itself if the connection breaks and it has an
			// "Idempotency-Key". It does not look for one in lower case.
			r.Header[strings.ToLower(how.Name)] = []string{key}
		}
	}
	return r, authorize(r.Header, conn.Profile.Auth, secret)
}

func without(pairs []pair, name string) []pair {
	var rest []pair
	for _, p := range pairs {
		if !strings.EqualFold(p.root(), name) {
			rest = append(rest, p)
		}
	}
	return rest
}

// authorize adds the key. Go cannot wipe the headers, only the caller's copy of the secret.
func authorize(h http.Header, auth policy.Auth, secret []byte) error {
	switch auth.Scheme {
	case "basic":
		if user, _, ok := bytes.Cut(secret, []byte(":")); !ok || len(user) == 0 {
			return errors.New("the secret must look like user:password")
		}
		h.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString(secret))
	case "headers":
		parts := bytes.SplitN(secret, []byte(":"), len(auth.Headers))
		for i, name := range auth.Headers {
			if i >= len(parts) || len(parts[i]) == 0 {
				return fmt.Errorf("the secret must have %d parts with colons in between", len(auth.Headers))
			}
			h.Set(name, string(parts[i]))
		}
	default:
		h.Set("Authorization", "Bearer "+string(secret))
	}
	return nil
}

// shortPart is the length up to which a part of a secret can turn up in an answer by chance.
const shortPart = 8

// confidential returns what must not turn up in an answer. The first part of a secret with
// several is a user name or key ID, which some vendors repeat in each answer.
func confidential(auth policy.Auth, secret []byte) [][]byte {
	parts := [][]byte{secret}
	switch auth.Scheme {
	case "basic":
		parts = bytes.SplitN(secret, []byte(":"), 2)
	case "headers":
		parts = bytes.SplitN(secret, []byte(":"), len(auth.Headers))
	}
	watch := [][]byte{secret}
	if auth.Scheme == "basic" {
		watch = append(watch, []byte(base64.StdEncoding.EncodeToString(secret)))
	}
	long := 0
	for _, part := range parts[1:] {
		if len(part) >= shortPart {
			watch, long = append(watch, part), long+1
		}
	}
	if long == 0 { // as in "key:" or "key:x", where the first part is the secret one
		watch = append(watch, parts[0])
	}
	return watch
}
