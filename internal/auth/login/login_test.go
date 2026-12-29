package login

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/authreins/ztg/internal/tenant"
	"github.com/authreins/ztg/pkg/contracts"
	"github.com/authreins/ztg/pkg/ext"
)

// The behavior with a real database is tested in internal/store/postgres.

func TestNewPasswordRules(t *testing.T) {
	for _, tc := range []struct {
		password string
		want     error
	}{
		{"", ErrPasswordShort},
		{"elevenchars", ErrPasswordShort},
		{"twelve chars", nil},
		{"éééééé", ErrPasswordShort}, // 12 bytes, but 6 characters
		{strings.Repeat("x", 72), nil},
		{strings.Repeat("x", 73), ErrPasswordLong},
		{strings.Repeat("é", 37), ErrPasswordLong},
	} {
		if err := checkNewPassword(tc.password); !errors.Is(err, tc.want) {
			t.Errorf("checkNewPassword(%q) = %v, want %v", tc.password, err, tc.want)
		}
	}
}

func TestNormalizeEmail(t *testing.T) {
	for in, want := range map[string]string{
		" Admin@Example.COM\n":         "admin@example.com",
		"a.b+c@example.com":            "a.b+c@example.com",
		"":                             "",
		"admin":                        "",
		"Ann <ann@example.com>":        "",
		"<ann@example.com>":            "",
		"a@example.com, b@example.com": "",
		"a b@example.com":              "",
		"a\x00@example.com":            "",
		"аdmin@example.com":            "", // the first letter is Cyrillic
		strings.Repeat("a", 250) + "@example.com": "",
	} {
		got, err := normalizeEmail(in)
		if got != want || (err == nil) != (want != "") {
			t.Errorf("normalizeEmail(%q) = %q, %v, want %q", in, got, err, want)
		}
	}
}

func TestSetupCode(t *testing.T) {
	master, a, b := bytes.Repeat([]byte{1}, 32), contracts.NewTenantID(), contracts.NewTenantID()
	code, err := SetupCode(master, a)
	if err != nil || len(code) != 14 || code[4] != '-' || code[9] != '-' {
		t.Fatalf("SetupCode = %q, %v", code, err)
	}
	again, _ := SetupCode(master, a)
	otherTenant, _ := SetupCode(master, b)
	otherKey, _ := SetupCode(bytes.Repeat([]byte{2}, 32), a)
	if again != code || otherTenant == code || otherKey == code {
		t.Errorf("codes: %s, again %s, other tenant %s, other key %s", code, again, otherTenant, otherKey)
	}
	if _, err := SetupCode(master, contracts.TenantID{}); err == nil {
		t.Error("made a code without a tenant")
	}
}

func TestTokenNeverPrints(t *testing.T) {
	if got := fmt.Sprintf("%v %s %q %+v %#v %x", Token("secret"), Token("secret"), Token("secret"), Token("secret"), Token("secret"), Token("secret")); strings.Contains(got, "secret") || strings.Contains(got, "736563") {
		t.Errorf("printed %s", got)
	}
}

// fakeStore answers only what a test sets. Anything else panics.
type fakeStore struct {
	Store
	user     User
	err      error
	password func() (User, string, error)
}

func (f fakeStore) ConsoleUser(ctx context.Context, _ contracts.UserID) (User, error) {
	if _, err := tenant.FromContext(ctx); err != nil {
		return User{}, err
	}
	return f.user, f.err
}
func (f fakeStore) HasUsers(context.Context) (bool, error) { return false, f.err }
func (f fakeStore) SessionUser(context.Context, TokenHash, time.Time) (contracts.UserID, error) {
	return contracts.UserID{}, f.err
}
func (f fakeStore) CountTry(_ context.Context, _ string, _, ends time.Time) (int, time.Time, error) {
	return 1, ends, f.err
}
func (f fakeStore) Password(context.Context, string) (User, string, error) { return f.password() }

func config(s Store) Config {
	return Config{
		Tenant: contracts.NewTenantID(), Store: s, SetupCode: "AAAA-BBBB-CCCC", PublicURL: "http://localhost:3000",
		Log: slog.New(slog.DiscardHandler), Now: time.Now, Cost: bcrypt.MinCost,
	}
}

func TestNewRefusesAnIncompleteConfig(t *testing.T) {
	if _, err := New(config(fakeStore{})); err != nil {
		t.Fatal(err)
	}
	for name, breakIt := range map[string]func(*Config){
		"tenant":     func(c *Config) { c.Tenant = contracts.TenantID{} },
		"store":      func(c *Config) { c.Store = nil },
		"setup code": func(c *Config) { c.SetupCode = " - " },
		"log":        func(c *Config) { c.Log = nil },
		"clock":      func(c *Config) { c.Now = nil },
		"no URL":     func(c *Config) { c.PublicURL = "" },
		"URL scheme": func(c *Config) { c.PublicURL = "javascript://x" },
		"URL host":   func(c *Config) { c.PublicURL = "https://" },
	} {
		c := config(fakeStore{})
		breakIt(&c)
		if _, err := New(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestDefaultCost(t *testing.T) {
	c := config(fakeStore{})
	c.Cost = 0
	l, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	if cost, err := bcrypt.Cost(l.decoy); err != nil || cost != 12 {
		t.Errorf("cost = %d, %v, want 12", cost, err)
	}
}

// A user who does not exist must cost as much time as one who does.
func TestUnknownUserStillHashes(t *testing.T) {
	l, err := New(config(fakeStore{password: func() (User, string, error) { return User{}, "", ErrNoUser }}))
	if err != nil {
		t.Fatal(err)
	}
	for range cap(l.slots) {
		l.slots <- struct{}{} // so that hashing has to wait
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, _, err := l.Login(ctx, "nobody@example.com", "a long password"); !errors.Is(err, context.Canceled) {
		t.Errorf("Login = %v, want it to wait for its turn to hash", err)
	}
}

// Even a password that matches the decoy must not sign anyone in.
func TestDecoyNeverMatches(t *testing.T) {
	l, err := New(config(fakeStore{password: func() (User, string, error) { return User{}, "", ErrNoUser }}))
	if err != nil {
		t.Fatal(err)
	}
	if l.decoy, err = bcrypt.GenerateFromPassword([]byte("a long password"), bcrypt.MinCost); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := l.Login(t.Context(), "nobody@example.com", "a long password"); !errors.Is(err, ErrBadCredentials) {
		t.Errorf("Login = %v, want ErrBadCredentials", err)
	}
}

type fakeProvider struct {
	id  ext.Identity
	err error
}

func (p fakeProvider) Authenticate(*http.Request) (ext.Identity, error) { return p.id, p.err }

func TestRequireFailsClosed(t *testing.T) {
	good := ext.Identity{Tenant: contracts.NewTenantID(), User: contracts.NewUserID()}
	admin := User{ID: good.User, Email: "a@example.com", Role: contracts.RoleAdmin}
	boom := errors.New("boom")
	for _, tc := range []struct {
		name     string
		provider fakeProvider
		store    fakeStore
		want     int
	}{
		{"signed in", fakeProvider{id: good}, fakeStore{user: admin}, 200},
		{"no session", fakeProvider{err: ext.ErrUnauthenticated}, fakeStore{user: admin}, 401},
		{"error with an identity", fakeProvider{id: good, err: boom}, fakeStore{user: admin}, 503},
		{"empty identity", fakeProvider{}, fakeStore{user: admin}, 401},
		{"no tenant", fakeProvider{id: ext.Identity{User: good.User}}, fakeStore{user: admin}, 401},
		{"no user ID", fakeProvider{id: ext.Identity{Tenant: good.Tenant}}, fakeStore{user: admin}, 401},
		{"user was deleted", fakeProvider{id: good}, fakeStore{err: ErrNoUser}, 401},
		{"database is down", fakeProvider{id: good}, fakeStore{err: boom}, 503},
	} {
		called := false
		h := Require(tc.provider, tc.store, slog.New(slog.DiscardHandler), http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			called = true
			u, ok := UserFrom(r.Context())
			if id, err := tenant.FromContext(r.Context()); !ok || u != admin || err != nil || id != good.Tenant {
				t.Errorf("%s: context has user %+v, tenant %v, %v", tc.name, u, id, err)
			}
		}))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), "GET", "/", nil))
		if w.Code != tc.want || called != (tc.want == 200) {
			t.Errorf("%s: status %d, handler called %t, want %d", tc.name, w.Code, called, tc.want)
		}
	}
}

// TestStillSignedIn changes something about the user while a request runs.
func TestStillSignedIn(t *testing.T) {
	good := ext.Identity{Tenant: contracts.NewTenantID(), User: contracts.NewUserID()}
	approver := User{ID: good.User, Role: contracts.RoleApprover}
	other := User{ID: contracts.NewUserID(), Role: contracts.RoleAdmin}
	for name, tc := range map[string]struct {
		provider fakeProvider
		store    fakeStore
		role     contracts.Role
		want     bool
	}{
		"nothing":          {fakeProvider{id: good}, fakeStore{user: approver}, contracts.RoleApprover, true},
		"signed out":       {fakeProvider{err: ext.ErrUnauthenticated}, fakeStore{user: approver}, contracts.RoleViewer, false},
		"user was deleted": {fakeProvider{id: good}, fakeStore{err: ErrNoUser}, contracts.RoleViewer, false},
		"database is down": {fakeProvider{id: good}, fakeStore{err: errors.New("boom")}, contracts.RoleViewer, false},
		"lower role":       {fakeProvider{id: good}, fakeStore{user: User{ID: good.User, Role: contracts.RoleViewer}}, contracts.RoleApprover, false},
		"another tenant":   {fakeProvider{id: ext.Identity{Tenant: contracts.NewTenantID(), User: good.User}}, fakeStore{user: approver}, contracts.RoleViewer, false},
		"another user":     {fakeProvider{id: ext.Identity{Tenant: good.Tenant, User: other.ID}}, fakeStore{user: other}, contracts.RoleViewer, false},
	} {
		h := Require(fakeProvider{id: good}, fakeStore{user: approver}, slog.New(slog.DiscardHandler), http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			if got := StillSignedIn(tc.provider, tc.store, r, tc.role); got != tc.want {
				t.Errorf("%s: StillSignedIn() = %t, want %t", name, got, tc.want)
			}
		}))
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), "GET", "/", nil))
	}
	if StillSignedIn(fakeProvider{id: good}, fakeStore{user: approver}, httptest.NewRequestWithContext(t.Context(), "GET", "/", nil), 0) {
		t.Error("a request that nobody has checked counts as signed in")
	}
}

// A broken database is a 503 that gives no details, never a sign-in or a wrong password.
// An unreadable password is an outage, not a wrong password.
func TestPasswordReadError(t *testing.T) {
	broken := errors.New("connection reset")
	l, err := New(config(fakeStore{password: func() (User, string, error) { return User{}, "", broken }}))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := l.Login(t.Context(), "a@example.com", "a long password"); !errors.Is(err, broken) || errors.Is(err, ErrBadCredentials) {
		t.Errorf("Login = %v, want the store's error", err)
	}
}

func TestStoreErrorsStayInside(t *testing.T) {
	var logs bytes.Buffer
	c := config(fakeStore{err: errors.New("dial postgres://secret-host")})
	c.Log = slog.New(slog.NewTextHandler(&logs, nil))
	l, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	h, err := l.Handler()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []*http.Request{
		httptest.NewRequestWithContext(t.Context(), "GET", "/api/v1/auth/setup", nil),
		httptest.NewRequestWithContext(t.Context(), "GET", "/api/v1/auth/session", nil),
		httptest.NewRequestWithContext(t.Context(), "POST", "/api/v1/auth/login", strings.NewReader(`{"email":"a@example.com","password":"a long password"}`)),
	} {
		logs.Reset()
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(&http.Cookie{Name: "ztg_session", Value: "x"})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		body, _ := io.ReadAll(w.Body)
		if w.Code != 503 || strings.Contains(string(body), "secret-host") || w.Header().Get("Set-Cookie") != "" {
			t.Errorf("%s %s = %d %s", r.Method, r.URL.Path, w.Code, body)
		}
		if !strings.Contains(logs.String(), "secret-host") {
			t.Errorf("%s %s: the cause was not logged", r.Method, r.URL.Path)
		}
	}
}
