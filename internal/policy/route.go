package policy

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"
)

// segment is a part of a path between two slashes: fixed text, or a parameter with fixed text
// around it, as in "{Sid}.json".
type segment struct {
	// before is all of it if there is no parameter.
	before, param, after string
}

// within reports whether all that s matches is also matched by other, if both match something.
func (s segment) within(other segment) bool {
	if other.param == "" || s.param == "" {
		return s.param == ""
	}
	return strings.HasPrefix(s.before, other.before) && strings.HasSuffix(s.after, other.after)
}

// match returns the parameter's value. text is not escaped.
func (s segment) match(text string) (value string, ok bool) {
	if s.param == "" {
		return "", text == s.before
	}
	value, before := strings.CutPrefix(text, s.before)
	value, after := strings.CutSuffix(value, s.after)
	return value, before && after && value != "" && plain(text)
}

// plain refuses text that a server could take for more than one part of a path, decode once more
// than it should, or trim. IsGraphic is false for control and invisible characters.
func plain(text string) bool {
	return text != "." && text != ".." && utf8.ValidString(text) && !strings.ContainsAny(text, `/\%?#;`) &&
		!strings.ContainsFunc(text, func(r rune) bool { return unicode.IsSpace(r) || !unicode.IsGraphic(r) })
}

// parseRoute splits a path such as "/v1/invoices/{invoice}".
func parseRoute(path string) ([]segment, error) {
	texts := strings.Split(path, "/")
	if len(texts) < 2 || texts[0] != "" {
		return nil, errors.New("the path must start with /")
	}
	var route []segment
	seen := map[string]bool{}
	for i, text := range texts[1:] {
		before, rest, open := strings.Cut(text, "{")
		param, after, closed := strings.Cut(rest, "}")
		s := segment{before, param, after}
		switch {
		case text == "" && i < len(texts)-2:
			return nil, errors.New("the path has an empty part")
		case !plain(text):
			return nil, fmt.Errorf("the path has characters that are not allowed: %q", text)
		case open && (!closed || param == "" || seen[param]) || strings.ContainsAny(before+param+after, "{}"):
			return nil, fmt.Errorf("a part of a path is text with at most one {parameter}, whose name is used once: %q", text)
		}
		seen[param] = open
		route = append(route, s)
	}
	return route, nil
}

// shape is the same for two routes that match the same paths.
func shape(route []segment) string {
	var b strings.Builder
	for _, s := range route {
		b.WriteString("/" + s.before)
		if s.param != "" {
			b.WriteString("{}" + s.after)
		}
	}
	return b.String()
}

// Match finds the operation that a request is for, with the parameters in its path and the path
// to send. The path must be escaped, as it was received. If more than one operation matches, it
// must be clear which one is meant: /orders/open comes before /orders/{id}. Otherwise there is
// none, because the vendor could choose the other one.
func (p *Profile) Match(method, path string) (op *Operation, params map[string]any, clean string) {
	if p == nil {
		return nil, nil, ""
	}
	var texts []string
	for _, part := range strings.Split(path, "/") {
		text, err := url.PathUnescape(part)
		if err != nil {
			return nil, nil, ""
		}
		texts = append(texts, text)
		clean += "/" + url.PathEscape(text)
	}
	if texts[0] != "" {
		return nil, nil, ""
	}
	texts, clean = texts[1:], clean[1:]
	var found []*Operation
	for i := range p.Operations {
		if o := &p.Operations[i]; o.Method == method && o.matches(texts) {
			found = append(found, o)
		}
	}
	for _, o := range found {
		if !o.closest(found) {
			continue
		}
		params = map[string]any{}
		for i, s := range o.route {
			if s.param != "" {
				params[s.param], _ = s.match(texts[i])
			}
		}
		return o, params, clean
	}
	return nil, nil, ""
}

func (op *Operation) matches(texts []string) bool {
	if len(texts) != len(op.route) {
		return false
	}
	for i, s := range op.route {
		value, ok := s.match(texts[i])
		if want := op.Params[s.param]; !ok || want != nil && !want.re.MatchString(value) {
			return false
		}
	}
	return true
}

// closest reports whether op describes every part of the path at least as closely as each of the
// others. No two operations have the same shape, so it is closer in some part.
func (op *Operation) closest(all []*Operation) bool {
	for _, other := range all {
		if other == op {
			continue
		}
		for i, s := range op.route {
			if !s.within(other.route[i]) {
				return false
			}
		}
	}
	return true
}
