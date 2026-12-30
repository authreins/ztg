package control

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/authreins/ztg/internal/auth/login"
	"github.com/authreins/ztg/internal/proxy"
	"github.com/authreins/ztg/internal/store/postgres"
	"github.com/authreins/ztg/pkg/contracts"
	"github.com/authreins/ztg/pkg/ext"
)

const (
	adminMail = "admin@example.com"
	goodPass  = "correct horse battery"
)

var serverURL = cmp.Or(os.Getenv("ZTG_TEST_DATABASE_URL"), "postgres://ztg_admin:ztg_dev_only@127.0.0.1:55432/ztg")

var testRedisURL = "redis://" + cmp.Or(os.Getenv("ZTG_TEST_REDIS_ADDR"), "127.0.0.1:56379") + "/" + testRedisDB

// newConfig points at an empty database of the dev Postgres (`make dev-up`).
func newConfig(t *testing.T) Config {
	t.Helper()
	cleanRedis(t)
	conn, err := pgx.Connect(t.Context(), serverURL)
	if err != nil {
		t.Fatal(err)
	}
	name := "ztg_test_" + strings.ToLower(rand.Text())
	if _, err := conn.Exec(t.Context(), "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// The test's own context is already cancelled here.
		ctx := context.Background()
		if _, err := conn.Exec(ctx, "DROP DATABASE "+name+" WITH (FORCE)"); err != nil {
			t.Error(err)
		}
		_ = conn.Close(ctx)
	})
	u, err := url.Parse(serverURL)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	return Config{
		ListenAddr: "127.0.0.1:0", PublicURL: "http://localhost:3200", GatewayURL: "https://gateway.test",
		// The other tests give the roles this password too, and the roles are shared.
		AdminDatabaseURL: u.String(), DatabasePassword: "ztg_dev_only", MasterKey: bytes.Repeat([]byte{7}, 32),
		RedisURL: testRedisURL, bcryptCost: bcrypt.MinCost, maintainPause: 50 * time.Millisecond,
	}
}

func start(t *testing.T, cfg Config, hooks ext.ControlHooks) (*App, string) {
	t.Helper()
	var logs bytes.Buffer
	app, err := NewControlApp(t.Context(), cfg, hooks, slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(app.Close)
	return app, logs.String()
}

func send(t *testing.T, app *App, method, path string, cookie *http.Cookie, body map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequestWithContext(t.Context(), method, "/api/v1/auth/"+path, bytes.NewReader(b))
	r.Header.Set("Content-Type", "application/json")
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	app.Handler().ServeHTTP(w, r)
	return w
}

var codeInLog = regexp.MustCompile(`setup_code=(\S+)`)

func TestFirstStartToResetPassword(t *testing.T) {
	cfg, hooks := newConfig(t), ext.Defaults().Control

	// Replicas that start together must agree on the tenant and the setup code.
	const n = 4
	apps, codes := make([]*App, n), make([]string, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			var logs bytes.Buffer
			app, err := NewControlApp(t.Context(), cfg, hooks, slog.New(slog.NewTextHandler(&logs, nil)))
			if err != nil {
				t.Errorf("replica %d: %v", i, err)
				return
			}
			t.Cleanup(app.Close)
			if m := codeInLog.FindStringSubmatch(logs.String()); m != nil {
				codes[i] = m[1]
			}
			apps[i] = app
		})
	}
	wg.Wait()
	if t.Failed() {
		t.FailNow()
	}
	for _, c := range codes {
		if c == "" || c != codes[0] {
			t.Fatalf("setup codes = %q, want the same one everywhere", codes)
		}
	}

	if w := send(t, apps[1], "POST", "setup", nil, map[string]string{"code": codes[0], "email": adminMail, "password": goodPass}); w.Code != 201 {
		t.Fatalf("setup = %d %s", w.Code, w.Body)
	}
	app, logs := start(t, cfg, hooks)
	if strings.Contains(logs, "setup_code") {
		t.Errorf("the setup code is printed although there is an admin: %s", logs)
	}
	w := send(t, app, "POST", "login", nil, map[string]string{"email": adminMail, "password": goodPass})
	if w.Code != 200 {
		t.Fatalf("login = %d %s", w.Code, w.Body)
	}
	session := w.Result().Cookies()[0]
	for range login.MaxTries + 1 {
		w = send(t, app, "POST", "login", nil, map[string]string{"email": adminMail, "password": "wrong password!"})
	}
	if w.Code != 429 {
		t.Fatalf("after too many tries = %d %s", w.Code, w.Body)
	}

	if _, err := ResetPassword(t.Context(), cfg, "nobody@example.com"); !errors.Is(err, login.ErrNoUser) {
		t.Errorf("ResetPassword of an unknown user = %v, want ErrNoUser", err)
	}
	password, err := ResetPassword(t.Context(), cfg, " Admin@Example.com ")
	if err != nil {
		t.Fatal(err)
	}
	if w := send(t, app, "GET", "session", session, nil); w.Code != 401 {
		t.Errorf("a session outlived the reset: %d %s", w.Code, w.Body)
	}
	if w := send(t, app, "POST", "login", nil, map[string]string{"email": adminMail, "password": password}); w.Code != 200 {
		t.Errorf("login with the new password = %d %s", w.Code, w.Body)
	}
	if w := send(t, app, "POST", "login", nil, map[string]string{"email": adminMail, "password": goodPass}); w.Code != 401 {
		t.Errorf("login with the old password = %d %s", w.Code, w.Body)
	}
}

// Migrating makes replicas queue, which mostly hides this race in the test above.
func TestDefaultTenantIsCreatedOnce(t *testing.T) {
	cfg := newConfig(t)
	app, _ := start(t, cfg, ext.ControlHooks{Auth: fakeProvider{}}) // creates no tenant
	const n = 16
	ids := make([]contracts.TenantID, n)
	begin := make(chan struct{})
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			<-begin
			var err error
			if ids[i], err = defaultTenant(t.Context(), app.store); err != nil {
				t.Error(err)
			}
		})
	}
	close(begin)
	wg.Wait()
	for _, id := range ids {
		if id.IsZero() || id != ids[0] {
			t.Fatalf("tenants = %v, want the same one everywhere", ids)
		}
	}
}

func TestRefusesASuspendedTenant(t *testing.T) {
	cfg := newConfig(t)
	start(t, cfg, ext.Defaults().Control)
	conn, err := pgx.Connect(t.Context(), cfg.AdminDatabaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	if _, err := conn.Exec(t.Context(), "UPDATE tenants SET status = 'suspended'"); err != nil {
		t.Fatal(err)
	}
	if app, err := NewControlApp(t.Context(), cfg, ext.Defaults().Control, slog.New(slog.DiscardHandler)); err == nil {
		app.Close()
		t.Error("started for a suspended tenant")
	}
}

func TestRefusesSeveralTenantsWithTheLocalLogin(t *testing.T) {
	// No database: this must be refused before anything is touched.
	if _, err := NewControlApp(t.Context(), Config{}, ext.ControlHooks{}, slog.New(slog.DiscardHandler)); err == nil || !strings.Contains(err.Error(), "ControlHooks.Auth") {
		t.Errorf("NewControlApp = %v, want it to ask for ControlHooks.Auth", err)
	}
}

type fakeProvider struct{ id ext.Identity }

func (p fakeProvider) Authenticate(r *http.Request) (ext.Identity, error) {
	if r.Header.Get("Cookie") == "" {
		return ext.Identity{}, ext.ErrUnauthenticated
	}
	return p.id, nil
}

func TestOtherProviderReplacesTheLocalLogin(t *testing.T) {
	cfg := newConfig(t)
	id := ext.Identity{Tenant: contracts.NewTenantID(), User: contracts.NewUserID()}
	app, logs := start(t, cfg, ext.ControlHooks{Auth: fakeProvider{id}})
	if strings.Contains(logs, "setup_code") {
		t.Errorf("a setup code is printed: %s", logs)
	}
	if _, err := app.store.LookupTenant(t.Context(), defaultSlug); !errors.Is(err, postgres.ErrTenantNotFound) {
		t.Errorf("LookupTenant = %v, want no default tenant", err)
	}
	for _, r := range [][2]string{{"POST", "login"}, {"POST", "setup"}, {"GET", "setup"}, {"POST", "password"}} {
		if w := send(t, app, r[0], r[1], nil, nil); w.Code != 404 {
			t.Errorf("%s %s = %d, want 404", r[0], r[1], w.Code)
		}
	}
	// The provider knows this user, but ZTG does not.
	for _, c := range []*http.Cookie{nil, {Name: "x", Value: "y"}} {
		if w := send(t, app, "GET", "session", c, nil); w.Code != 401 {
			t.Errorf("session = %d %s, want 401", w.Code, w.Body)
		}
	}
}

func TestRun(t *testing.T) {
	cfg := newConfig(t)
	app, _ := start(t, cfg, ext.Defaults().Control)
	ctx, cancel := context.WithCancel(t.Context())
	pr := make(chan string, 1)
	app.log = slog.New(slog.NewTextHandler(writerFunc(func(b []byte) (int, error) {
		if m := regexp.MustCompile(`addr=(\S+)`).FindSubmatch(b); m != nil {
			pr <- string(m[1])
		}
		return len(b), nil
	}), nil))
	done := make(chan error, 1)
	go func() { done <- app.Run(ctx) }()
	select {
	case addr := <-pr:
		req, err := http.NewRequestWithContext(t.Context(), "GET", "http://"+addr+"/api/v1/auth/setup", nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if res.StatusCode != 200 {
			t.Errorf("status = %d, want 200", res.StatusCode)
		}
	case err := <-done:
		t.Fatalf("Run = %v before it listened", err)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Run = %v, want nil after it is stopped", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop")
	}

	cfg.ListenAddr = "not an address"
	broken, _ := start(t, cfg, ext.Defaults().Control)
	if err := broken.Run(t.Context()); err == nil {
		t.Error("Run on a bad address succeeded")
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(b []byte) (int, error) { return f(b) }

func TestConfigFromEnv(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	good := map[string]string{
		"ZTG_ADMIN_DATABASE_URL": "postgres://owner:s3cret@db:5432/ztg?sslmode=require",
		"ZTG_DATABASE_PASSWORD":  "p@ss/word",
		"ZTG_MASTER_KEY":         key,
		"ZTG_REDIS_URL":          "rediss://user:s3cret@cache:6379/2",
	}
	env := func(change ...string) func(string) string {
		return func(name string) string {
			for i := 0; i < len(change); i += 2 {
				if change[i] == name {
					return change[i+1]
				}
			}
			return good[name]
		}
	}
	cfg, err := ConfigFromEnv(env())
	if err != nil {
		t.Fatal(err)
	}
	for value, want := range map[string]bool{"true": true, "false": false, "": false} {
		if cfg, err := ConfigFromEnv(env("ALLOW_PRIVATE_UPSTREAMS", value)); err != nil || cfg.AllowPrivateUpstreams != want {
			t.Errorf("ALLOW_PRIVATE_UPSTREAMS=%q = %t, %v", value, cfg.AllowPrivateUpstreams, err)
		}
	}
	if yes, err := proxy.AllowPrivate("yes"); yes || err == nil {
		t.Errorf("ALLOW_PRIVATE_UPSTREAMS=yes = %t, %v", yes, err)
	}
	if cfg.ListenAddr != ":8080" || cfg.PublicURL != "http://localhost:3200" || cfg.GatewayURL != "http://localhost:8443" {
		t.Errorf("defaults = %q, %q, %q", cfg.ListenAddr, cfg.PublicURL, cfg.GatewayURL)
	}
	u, err := roleURL(cfg, appRole)
	if want := "postgres://ztg_app:p%40ss%2Fword@db:5432/ztg?sslmode=require"; err != nil || u != want {
		t.Errorf("roleURL = %q, %v, want %q", u, err, want)
	}
	if s := fmt.Sprintf("%v %+v %#v %s", cfg, cfg, &cfg, cfg); strings.Contains(s, "s3cret") || strings.Contains(s, "p@ss") {
		t.Errorf("a printed config shows a secret: %s", s)
	}
	for _, tc := range []struct{ name, value string }{
		{"ZTG_ADMIN_DATABASE_URL", ""},
		{"ZTG_ADMIN_DATABASE_URL", "host=db password=s3cret"},
		{"ZTG_ADMIN_DATABASE_URL", "postgres://owner:s3cret@db:port/ztg"},
		{"ZTG_ADMIN_DATABASE_URL", "postgres://db/ztg?user=owner"},
		{"ZTG_ADMIN_DATABASE_URL", "postgres://owner@db/ztg?password=s3cret"},
		{"ZTG_DATABASE_PASSWORD", ""},
		{"ZTG_REDIS_URL", ""},
		{"ZTG_REDIS_URL", "cache:6379"},
		{"ZTG_REDIS_URL", "redis://user:s3cret@cache:port"},
		{"ZTG_REDIS_URL", "redis://cache?password=s3cret"},
		{"ZTG_MASTER_KEY", ""},
		{"ZTG_MASTER_KEY", "s3cret"},
		{"ALLOW_PRIVATE_UPSTREAMS", "yes"},
		{"ZTG_GATEWAY_URL", "gateway.example.com?s3cret"},
	} {
		_, err := ConfigFromEnv(env(tc.name, tc.value))
		if err == nil || !strings.Contains(err.Error(), tc.name) || strings.Contains(err.Error(), "s3cret") {
			t.Errorf("%s=%q: error = %v, want one that names it and shows no secret", tc.name, tc.value, err)
		}
	}
	if _, err := ConfigFromEnv(func(string) string { return "" }); err == nil || strings.Count(err.Error(), "ZTG_") < 4 {
		t.Errorf("error = %v, want every missing variable at once", err)
	}
}

type stubAuthProvider struct {
	id ext.Identity
}

func (s stubAuthProvider) Authenticate(r *http.Request) (ext.Identity, error) {
	if r.Header.Get("X-Test-Auth") != "ok" {
		return ext.Identity{}, ext.ErrUnauthenticated
	}
	return s.id, nil
}

func TestProvisioningAndExtensionRoutes(t *testing.T) {
	cfg := newConfig(t)
	var auth stubAuthProvider
	hooks := ext.ControlHooks{
		Edition: "test-multi",
		Auth:    stubAuthProviderFunc(func(r *http.Request) (ext.Identity, error) { return auth.Authenticate(r) }),
		Routes: func(mux *http.ServeMux, rc ext.RouteContext) {
			mux.Handle("GET /api/v1/ext/whoami", rc.Require(contracts.RoleViewer, func(w http.ResponseWriter, r *http.Request) {
				id, ok := rc.Identity(r)
				if !ok {
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				w.WriteHeader(http.StatusOK)
				_, _ = fmt.Fprintf(w, "%s:%s", id.Tenant, id.User)
			}))
			mux.Handle("POST /api/v1/ext/admin-only", rc.Require(contracts.RoleAdmin, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			}))
		},
	}
	app, _ := start(t, cfg, hooks)

	// GET /healthz responds 200 without auth.
	hw := httptest.NewRecorder()
	app.Handler().ServeHTTP(hw, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/healthz", nil))
	if hw.Code != http.StatusOK {
		t.Fatalf("GET /healthz = %d, want 200", hw.Code)
	}

	// EnsureTenant is idempotent; first user becomes admin, second becomes viewer.
	tid, err := app.EnsureTenant(t.Context(), "acme-one", "Acme One")
	if err != nil {
		t.Fatal(err)
	}
	tid2, err := app.EnsureTenant(t.Context(), "acme-one", "Acme One")
	if err != nil || tid2 != tid {
		t.Fatalf("second EnsureTenant = (%v, %v), want %v", tid2, err, tid)
	}
	u1, created, err := app.EnsureUser(t.Context(), tid, "admin@acme.test", 0)
	if err != nil || !created || u1.Role != contracts.RoleAdmin {
		t.Fatalf("first EnsureUser = (%+v, %v, %v), want admin", u1, created, err)
	}
	u2, created, err := app.EnsureUser(t.Context(), tid, "viewer@acme.test", 0)
	if err != nil || !created || u2.Role != contracts.RoleViewer {
		t.Fatalf("second EnsureUser = (%+v, %v, %v), want viewer", u2, created, err)
	}

	// Refuses demoting the last admin, allows after promoting a second admin.
	if err := app.SetUserRole(t.Context(), tid, u1.ID, contracts.RoleViewer); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("demote last admin = %v, want ErrLastAdmin", err)
	}
	if err := app.SetUserRole(t.Context(), tid, u2.ID, contracts.RoleAdmin); err != nil {
		t.Fatalf("promote u2 = %v", err)
	}
	if err := app.SetUserRole(t.Context(), tid, u1.ID, contracts.RoleApprover); err != nil {
		t.Fatalf("demote u1 after promoting u2 = %v", err)
	}

	users, err := app.ListUsers(t.Context(), tid)
	if err != nil || len(users) != 2 {
		t.Fatalf("ListUsers = (%d, %v), want 2", len(users), err)
	}

	// Extension route enforces auth + role.
	auth.id = ext.Identity{Tenant: tid, User: u1.ID} // now approver
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/ext/whoami", nil)
	req.Header.Set("X-Test-Auth", "ok")
	w := httptest.NewRecorder()
	app.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK || w.Body.String() != fmt.Sprintf("%s:%s", tid, u1.ID) {
		t.Fatalf("whoami = %d %q", w.Code, w.Body.String())
	}

	reqAdmin := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/ext/admin-only", nil)
	reqAdmin.Header.Set("X-Test-Auth", "ok")
	reqAdmin.Header.Set("Origin", cfg.PublicURL)
	wAdmin := httptest.NewRecorder()
	app.Handler().ServeHTTP(wAdmin, reqAdmin)
	if wAdmin.Code != http.StatusForbidden {
		t.Fatalf("approver hitting admin-only route = %d, want 403", wAdmin.Code)
	}
}

type stubAuthProviderFunc func(*http.Request) (ext.Identity, error)

func (f stubAuthProviderFunc) Authenticate(r *http.Request) (ext.Identity, error) { return f(r) }
