// Package httpjson reads requests and writes answers in the REST API's one JSON format, and
// refuses changes that another site sends. It knows nothing about what the API does.
package httpjson

import (
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
)

// Problem is an error that the caller of the API may see.
type Problem struct {
	Status  int    `json:"-"`
	Code    string `json:"code"`
	Message string `json:"message"`
	// RetryAfter is in seconds.
	RetryAfter int `json:"retry_after_seconds,omitzero"`
}

func (p *Problem) Error() string { return p.Code + ": " + p.Message }

// Decode reads a JSON body of at most limit bytes into v. It refuses unknown and repeated
// fields. Its error is always a *Problem, and never quotes a value, which can be a password.
func Decode(w http.ResponseWriter, r *http.Request, limit int64, v any) error {
	if t, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || t != "application/json" {
		return &Problem{Status: http.StatusUnsupportedMediaType, Code: "NOT_JSON", Message: "Send JSON."}
	}
	err := json.UnmarshalRead(http.MaxBytesReader(w, r.Body, limit), v, json.RejectUnknownMembers(true))
	if err == nil {
		return nil
	}
	p := &Problem{Status: http.StatusBadRequest, Code: "BAD_REQUEST", Message: "The request could not be read."}
	var where jsontext.Pointer
	if e, ok := errors.AsType[*json.SemanticError](err); ok {
		where = e.JSONPointer
	} else if e, ok := errors.AsType[*jsontext.SyntacticError](err); ok {
		where = e.JSONPointer
	}
	if where != "" {
		p.Message = fmt.Sprintf("The request could not be read. Check %s.", where)
	}
	return p
}

// Reply sends v, or nothing if it is nil.
func Reply(w http.ResponseWriter, status int, v any) {
	if v == nil {
		w.WriteHeader(status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.MarshalWrite(w, v) // the client is gone if this fails
}

// Fail sends a problem.
func Fail(w http.ResponseWriter, p *Problem) {
	Reply(w, p.Status, map[string]*Problem{"error": p})
}

// Origin returns the scheme and host of the URL where browsers open the console.
func Origin(publicURL string) (string, error) {
	u, err := url.Parse(publicURL)
	if err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" {
		return "", fmt.Errorf("the public URL %q must start with https:// or http://", publicURL)
	}
	return u.Scheme + "://" + u.Host, nil
}

// Protect refuses requests that change something and come from another site than origin. It
// also keeps answers out of caches.
func Protect(origin string, next http.Handler) (http.Handler, error) {
	// The console may reach the API through its own server, which changes the Host header.
	csrf := http.NewCrossOriginProtection()
	if err := csrf.AddTrustedOrigin(origin); err != nil {
		return nil, err
	}
	csrf.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		Fail(w, &Problem{Status: http.StatusForbidden, Code: "CROSS_ORIGIN", Message: "This request came from another site."})
	}))
	next = csrf.Handler(next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		next.ServeHTTP(w, r)
	}), nil
}
