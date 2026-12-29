package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/authreins/ztg/internal/auth/login"
	"github.com/authreins/ztg/pkg/contracts"
	"github.com/authreins/ztg/pkg/ext"
)

const (
	setupCode = "K7QF-29XM-4TRD"
	adminMail = "admin@example.com"
	goodPass  = "correct horse battery"
)

// console is a gateway of its own: a new tenant with the login API and a clock to move.
type console struct {
	t      *testing.T
	store  *Store
	tenant contracts.TenantID
	ctx    context.Context
	local  *login.Local
	api    http.Handler
	logs   *bytes.Buffer

	mu  sync.Mutex
	now time.Time
}

func newConsole(t *testing.T, publicURL string) *console {
	t.Helper()
	s := openStore(t)
	id, ctx := newTenant(t, s)
	c := &console{t: t, store: s, tenant: id, ctx: ctx, logs: &bytes.Buffer{}, now: now}
	c.local = c.gateway(id, publicURL)
	var err error
	if c.api, err = c.local.Handler(); err != nil {
		t.Fatal(err)
	}
	return c
}

func (c *console) gateway(id contracts.TenantID, publicURL string) *login.Local {
	c.t.Helper()
	l, err := login.New(login.Config{
		Tenant: id, Store: c.store, SetupCode: setupCode, PublicURL: publicURL, Cost: bcrypt.MinCost,
		Log: slog.New(slog.NewTextHandler(c.logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Now: func() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now },
	})
	if err != nil {
		c.t.Fatal(err)
	}
	return l
}

func (c *console) wait(d time.Duration) { c.mu.Lock(); c.now = c.now.Add(d); c.mu.Unlock() }

type answer struct {
	status int
	header http.Header
	cookie *http.Cookie
	body   string
}

// code is the machine-readable part of an error answer.
func (a answer) code() string {
	var e struct{ Error struct{ Code string } }
	_ = json.Unmarshal([]byte(a.body), &e)
	return e.Error.Code
}

func (c *console) send(method, path string, cookie *http.Cookie, body any, edit ...func(*http.Request)) answer {
	c.t.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		c.t.Fatal(err)
	}
	r := httptest.NewRequestWithContext(c.t.Context(), method, "http://localhost:3000/api/v1/auth/"+path, bytes.NewReader(b))
	r.Header.Set("Content-Type", "application/json")
	if cookie != nil {
		r.AddCookie(cookie)
	}
	for _, e := range edit {
		e(r)
	}
	w := httptest.NewRecorder()
	c.api.ServeHTTP(w, r)
	a := answer{status: w.Code, header: w.Header(), body: w.Body.String()}
	if cs := w.Result().Cookies(); len(cs) > 0 {
		a.cookie = cs[0]
	}
	return a
}

func (c *console) want(a answer, status int, code string) answer {
	c.t.Helper()
	if a.status != status || a.code() != code {
		c.t.Fatalf("answer = %d %s, want %d %q", a.status, a.body, status, code)
	}
	return a
}

func (c *console) setup() *http.Cookie {
	c.t.Helper()
	return c.want(c.send("POST", "setup", nil, map[string]string{"code": setupCode, "email": adminMail, "password": goodPass}), 201, "").cookie
}

func (c *console) login(email, password string) answer {
	c.t.Helper()
	return c.send("POST", "login", nil, map[string]string{"email": email, "password": password})
}

func (c *console) signedIn(cookie *http.Cookie) bool {
	c.t.Helper()
	a := c.send("GET", "session", cookie, nil)
	if a.status != 200 && (a.status != 401 || a.code() != "UNAUTHENTICATED") {
		c.t.Fatalf("session = %d %s", a.status, a.body)
	}
	return a.status == 200
}

func (c *console) count(sql string) (n int) {
	c.t.Helper()
	if err := connectAs(c.t, testURL).QueryRow(c.t.Context(), sql, c.tenant).Scan(&n); err != nil {
		c.t.Fatal(err)
	}
	return n
}

func TestFirstAdmin(t *testing.T) {
	c := newConsole(t, "http://localhost:3000")
	required := func(want bool) {
		t.Helper()
		if a := c.want(c.send("GET", "setup", nil, nil), 200, ""); !strings.Contains(a.body, `{"required":`+strconv.FormatBool(want)+`}`) {
			t.Errorf("setup = %s, want required %t", a.body, want)
		}
	}
	try := func(code, email, password string) answer {
		return c.send("POST", "setup", nil, map[string]string{"code": code, "email": email, "password": password})
	}
	required(true)
	c.want(try("K7QF-29XM-4TRE", adminMail, goodPass), 403, "WRONG_SETUP_CODE")
	c.want(try("", adminMail, goodPass), 403, "WRONG_SETUP_CODE")
	c.want(try(setupCode, "admin", goodPass), 422, "INVALID_EMAIL")
	c.want(try(setupCode, adminMail, "short"), 422, "PASSWORD_TOO_SHORT")
	c.want(try(setupCode, adminMail, strings.Repeat("x", 73)), 422, "PASSWORD_TOO_LONG")
	required(true)

	a := c.want(try(" k7qf 29xm 4trd ", "Admin@Example.com", goodPass), 201, "")
	var in struct {
		User      login.User `json:"user"`
		ExpiresAt time.Time  `json:"expires_at"`
	}
	if err := json.Unmarshal([]byte(a.body), &in); err != nil {
		t.Fatal(err)
	}
	if in.User.Email != adminMail || in.User.Role != contracts.RoleAdmin || !in.ExpiresAt.Equal(now.Add(12*time.Hour)) {
		t.Errorf("signed in as %+v until %v", in.User, in.ExpiresAt)
	}
	if !c.signedIn(a.cookie) {
		t.Error("the first admin is not signed in")
	}
	required(false)
	c.want(try(setupCode, "second@example.com", goodPass), 409, "ALREADY_SET_UP")
	c.want(try("wrong", "second@example.com", goodPass), 403, "WRONG_SETUP_CODE")
}

func TestOnlyOneFirstAdmin(t *testing.T) {
	c := newConsole(t, "http://localhost:3000")
	const n = 8
	statuses := make([]int, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			statuses[i] = c.send("POST", "setup", nil, map[string]string{
				"code": setupCode, "email": "admin" + strconv.Itoa(i) + "@example.com", "password": goodPass,
			}).status
		})
	}
	wg.Wait()
	created := 0
	for _, s := range statuses {
		if s == 201 {
			created++
		} else if s != 409 {
			t.Errorf("status %d, want 201 or 409", s)
		}
	}
	if users := c.count("SELECT count(*) FROM users WHERE tenant_id = $1"); created != 1 || users != 1 {
		t.Errorf("%d setups succeeded and %d users exist, want 1 and 1", created, users)
	}
}

// The test above passes by luck if the setups happen not to overlap. Here they always do.
func TestSecondSetupWaitsForTheFirst(t *testing.T) {
	c := newConsole(t, "http://localhost:3000")
	first := connectAs(t, testURL)
	tx, err := first.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(t.Context(), "SELECT FROM tenant_policy_state WHERE tenant_id = $1 FOR UPDATE", c.tenant); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(t.Context(), "INSERT INTO users (tenant_id, id, email, role) VALUES ($1, $2, 'first@example.com', 'admin')", c.tenant, contracts.NewUserID()); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- c.store.CreateFirstAdmin(c.ctx, login.User{ID: contracts.NewUserID(), Email: adminMail, Role: contracts.RoleAdmin}, "hash")
	}()
	waitUntilBlocked(t, first, done)
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, login.ErrAlreadySetUp) {
		t.Errorf("CreateFirstAdmin = %v, want ErrAlreadySetUp", err)
	}
}

func TestLogin(t *testing.T) {
	c := newConsole(t, "http://localhost:3000")
	c.setup()
	if a := c.want(c.login(" ADMIN@example.com ", goodPass), 200, ""); !c.signedIn(a.cookie) {
		t.Error("not signed in after the right password")
	}
	wrong := c.want(c.login(adminMail, "wrong password!"), 401, "BAD_CREDENTIALS")
	unknown := c.want(c.login("nobody@example.com", goodPass), 401, "BAD_CREDENTIALS")
	if wrong.body != unknown.body {
		t.Errorf("the answers tell who has an account: %s and %s", wrong.body, unknown.body)
	}
	c.want(c.login("not an email", goodPass), 401, "BAD_CREDENTIALS")
	c.want(c.login(adminMail, ""), 401, "BAD_CREDENTIALS")
	if wrong.cookie != nil {
		t.Error("a wrong password sets a cookie")
	}
}

// bcrypt reads only 72 bytes, so a longer password that starts right would match.
func TestLongPasswordDoesNotMatchItsStart(t *testing.T) {
	c := newConsole(t, "http://localhost:3000")
	long := strings.Repeat("x", 72)
	c.want(c.send("POST", "setup", nil, map[string]string{"code": setupCode, "email": adminMail, "password": long}), 201, "")
	c.want(c.login(adminMail, long), 200, "")
	c.want(c.login(adminMail, long+"y"), 401, "BAD_CREDENTIALS")
}

func TestUserWithoutPasswordCannotUseIt(t *testing.T) {
	c := newConsole(t, "http://localhost:3000")
	if _, err := connectAs(t, testURL).Exec(t.Context(), "INSERT INTO users (tenant_id, id, email, role) VALUES ($1, $2, 'sso@example.com', 'admin')", c.tenant, contracts.NewUserID()); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"", goodPass} {
		c.want(c.login("sso@example.com", p), 401, "BAD_CREDENTIALS")
	}
	// Not found rather than an empty hash, which would answer faster than other emails.
	if _, _, err := c.store.Password(c.ctx, "sso@example.com"); !errors.Is(err, login.ErrNoUser) {
		t.Errorf("Password = %v, want ErrNoUser", err)
	}
}

func TestTriesAreLimited(t *testing.T) {
	for _, email := range []string{adminMail, "nobody@example.com"} {
		c := newConsole(t, "http://localhost:3000")
		c.setup()
		// All at once, so that none may slip through before the others are counted.
		const n = 30
		statuses := make([]int, n)
		var wg sync.WaitGroup
		for i := range n {
			wg.Go(func() { statuses[i] = c.login(email, "wrong password!").status })
		}
		wg.Wait()
		got := map[int]int{}
		for _, s := range statuses {
			got[s]++
		}
		if got[401] != 10 || got[429] != 20 {
			t.Errorf("%s: answers %v, want 10 checked and 20 refused", email, got)
		}
		c.wait(5 * time.Minute)
		a := c.want(c.login(email, goodPass), 429, "TOO_MANY_TRIES")
		if a.header.Get("Retry-After") != "600" || !strings.Contains(a.body, `"retry_after_seconds":600`) {
			t.Errorf("%s: retry after %s, body %s, want 600 seconds", email, a.header.Get("Retry-After"), a.body)
		}
		// Trying while locked must not extend the lock.
		c.wait(10*time.Minute - time.Second)
		c.want(c.login(email, goodPass), 429, "TOO_MANY_TRIES")
		c.wait(time.Second)
		if a := c.login(email, goodPass); (a.status == 200) != (email == adminMail) || a.status == 429 {
			t.Errorf("%s: after the lock: %d %s", email, a.status, a.body)
		}
	}
}

func TestSuccessForgetsTries(t *testing.T) {
	c := newConsole(t, "http://localhost:3000")
	c.setup()
	for range 3 {
		for range 9 {
			c.want(c.login(adminMail, "wrong password!"), 401, "BAD_CREDENTIALS")
		}
		c.want(c.login(adminMail, goodPass), 200, "")
	}
}

// An attacker can try any number of emails, so old counts must not pile up.
func TestOldTriesAreDeleted(t *testing.T) {
	c := newConsole(t, "http://localhost:3000")
	for i := range 5 {
		c.login("nobody"+strconv.Itoa(i)+"@example.com", "wrong password!")
	}
	c.wait(login.TryWindow)
	c.login("last@example.com", "wrong password!")
	if n := c.count("SELECT count(*) FROM login_attempts WHERE tenant_id = $1"); n != 1 {
		t.Errorf("%d counts are stored, want 1", n)
	}
}

func TestSessionEnds(t *testing.T) {
	c := newConsole(t, "http://localhost:3000")
	first := c.setup()
	c.wait(login.SessionTTL - time.Second)
	if !c.signedIn(first) {
		t.Error("the session ended early")
	}
	c.wait(time.Second)
	if c.signedIn(first) {
		t.Error("the session outlived its 12 hours")
	}
	second := c.login(adminMail, goodPass).cookie
	if n := c.count("SELECT count(*) FROM sessions WHERE tenant_id = $1"); n != 1 {
		t.Errorf("%d sessions are stored, want the ended one gone", n)
	}

	third := c.login(adminMail, goodPass).cookie
	out := c.want(c.send("POST", "logout", second, nil), 204, "")
	if out.cookie == nil || out.cookie.Value != "" || !out.cookie.Expires.Before(now) {
		t.Errorf("logout sets the cookie %v", out.cookie)
	}
	if c.signedIn(second) || !c.signedIn(third) {
		t.Error("logout must end exactly its own session")
	}
	c.want(c.send("POST", "logout", nil, nil), 204, "")

	for _, bad := range []*http.Cookie{nil, {Name: third.Name, Value: "x"}, {Name: third.Name}, {Name: "__Host-ztg_session", Value: third.Value}} {
		if c.signedIn(bad) {
			t.Errorf("signed in with the cookie %v", bad)
		}
	}
	if _, err := connectAs(t, testURL).Exec(t.Context(), "DELETE FROM users WHERE tenant_id = $1", c.tenant); err != nil {
		t.Fatal(err)
	}
	if c.signedIn(third) {
		t.Error("a deleted user is still signed in")
	}
}

func TestRoleIsReadEveryTime(t *testing.T) {
	c := newConsole(t, "http://localhost:3000")
	cookie := c.setup()
	if _, err := connectAs(t, testURL).Exec(t.Context(), "UPDATE users SET role = 'viewer' WHERE tenant_id = $1", c.tenant); err != nil {
		t.Fatal(err)
	}
	if a := c.send("GET", "session", cookie, nil); !strings.Contains(a.body, `"role":"viewer"`) {
		t.Errorf("session = %s, want the new role", a.body)
	}
}

func TestSessionBelongsToOneTenant(t *testing.T) {
	c := newConsole(t, "http://localhost:3000")
	cookie := c.setup()
	r := httptest.NewRequestWithContext(t.Context(), "GET", "/", nil)
	r.AddCookie(cookie)
	if id, err := c.local.Authenticate(r); err != nil || id.Tenant != c.tenant || id.User.IsZero() {
		t.Errorf("Authenticate = %+v, %v", id, err)
	}
	other, _ := newTenant(t, c.store)
	if id, err := c.gateway(other, "http://localhost:3000").Authenticate(r); !errors.Is(err, ext.ErrUnauthenticated) {
		t.Errorf("another tenant accepts the session: %+v, %v", id, err)
	}
}

func TestCookie(t *testing.T) {
	for publicURL, name := range map[string]string{"http://localhost:3000": "ztg_session", "https://ztg.example.com": "__Host-ztg_session"} {
		c := newConsole(t, publicURL)
		k := c.setup()
		if k.Name != name || k.Secure != strings.HasPrefix(publicURL, "https") || !k.HttpOnly || k.SameSite != http.SameSiteLaxMode || k.Path != "/" || k.Domain != "" || !k.Expires.Equal(now.Add(login.SessionTTL)) {
			t.Errorf("%s: cookie %v", publicURL, k)
		}
		if !c.signedIn(k) {
			t.Errorf("%s: not signed in", publicURL)
		}
	}
}

func TestChangePassword(t *testing.T) {
	c := newConsole(t, "http://localhost:3000")
	mine := c.setup()
	other := c.login(adminMail, goodPass).cookie
	change := func(cookie *http.Cookie, current, next string) answer {
		return c.send("POST", "password", cookie, map[string]string{"current": current, "new": next})
	}
	const next = "a different password"
	c.want(change(nil, goodPass, next), 401, "UNAUTHENTICATED")
	c.want(change(mine, "wrong password!", next), 401, "BAD_CREDENTIALS")
	c.want(change(mine, goodPass, "short"), 422, "PASSWORD_TOO_SHORT")
	if !c.signedIn(other) {
		t.Fatal("a refused change ended a session")
	}
	c.want(change(mine, goodPass, next), 204, "")
	if !c.signedIn(mine) || c.signedIn(other) {
		t.Error("a change must keep this session and end the others")
	}
	c.want(c.login(adminMail, goodPass), 401, "BAD_CREDENTIALS")
	c.want(c.login(adminMail, next), 200, "")
	for range 9 {
		c.want(change(mine, "wrong password!", goodPass), 401, "BAD_CREDENTIALS")
	}
	c.want(change(mine, next, next+"!"), 204, "") // the tenth try, which forgets them all
	// Someone at an unlocked screen must not get unlimited guesses either.
	for range 10 {
		c.want(change(mine, "wrong password!", goodPass), 401, "BAD_CREDENTIALS")
	}
	c.want(change(mine, next+"!", goodPass), 429, "TOO_MANY_TRIES")
}

// waitUntilBlocked returns once a call waits for holder's transaction. It fails if the call
// ends without waiting.
func waitUntilBlocked(t *testing.T, holder *pgx.Conn, done <-chan error) {
	t.Helper()
	watcher := connectAs(t, testURL)
	for deadline := time.Now().Add(10 * time.Second); ; {
		var blocked bool
		if err := watcher.QueryRow(t.Context(), "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND $1 = ANY (pg_blocking_pids(pid)))", int32(holder.PgConn().PID())).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			return
		}
		if len(done) > 0 || time.Now().After(deadline) {
			t.Fatal("the call did not wait for the other transaction")
		}
	}
}

// A sign-in that checked the old password must not survive a change that is happening at
// the same moment.
func TestLoginCannotOvertakeAPasswordChange(t *testing.T) {
	c := newConsole(t, "http://localhost:3000")
	c.setup()
	u, hash, err := c.store.Password(c.ctx, adminMail)
	if err != nil {
		t.Fatal(err)
	}
	admin := connectAs(t, testURL)
	tx, err := admin.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(t.Context(), "UPDATE users SET password_hash = 'new' WHERE tenant_id = $1", c.tenant); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- c.store.StartSession(c.ctx, u, hash, login.Session{Token: login.TokenHash{1}, ExpiresAt: now.Add(time.Hour)}, now)
	}()
	waitUntilBlocked(t, admin, done)
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, login.ErrBadCredentials) {
		t.Errorf("StartSession = %v, want ErrBadCredentials", err)
	}
	if err := c.store.ChangePassword(c.ctx, u, hash, "newer", login.TokenHash{}); !errors.Is(err, login.ErrBadCredentials) {
		t.Errorf("ChangePassword with an old hash = %v, want ErrBadCredentials", err)
	}
}

func TestOtherSitesAreRefused(t *testing.T) {
	c := newConsole(t, "https://ztg.example.com")
	cookie := c.setup()
	header := func(kv ...string) func(*http.Request) {
		return func(r *http.Request) {
			for i := 0; i < len(kv); i += 2 {
				r.Header.Set(kv[i], kv[i+1])
			}
		}
	}
	for _, h := range []func(*http.Request){
		header("Sec-Fetch-Site", "cross-site", "Origin", "https://evil.example"),
		header("Sec-Fetch-Site", "same-site", "Origin", "https://blog.example.com"),
		header("Origin", "https://evil.example"),
		header("Origin", "http://ztg.example.com"),
	} {
		c.want(c.send("POST", "logout", cookie, nil, h), 403, "CROSS_ORIGIN")
	}
	if !c.signedIn(cookie) {
		t.Error("another site ended the session")
	}
	// The console's own server forwards requests with a Host of its own.
	c.want(c.send("POST", "logout", cookie, nil, header("Origin", "https://ztg.example.com")), 204, "")
}

func TestBadRequests(t *testing.T) {
	c := newConsole(t, "http://localhost:3000")
	c.setup()
	raw := func(contentType, body string) answer {
		r := httptest.NewRequestWithContext(t.Context(), "POST", "/api/v1/auth/login", strings.NewReader(body))
		r.Header.Set("Content-Type", contentType)
		w := httptest.NewRecorder()
		c.api.ServeHTTP(w, r)
		return answer{status: w.Code, header: w.Header(), body: w.Body.String()}
	}
	good := `{"email":"` + adminMail + `","password":"` + goodPass + `"}`
	if a := c.want(raw("application/json; charset=utf-8", good), 200, ""); a.header.Get("Cache-Control") != "no-store" {
		t.Errorf("headers = %v, want no-store", a.header)
	}
	c.want(raw("text/plain", good), 415, "NOT_JSON")
	c.want(raw("", good), 415, "NOT_JSON")
	for _, body := range []string{"", "[]", good + good, strings.Replace(good, "{", `{"role":"admin",`, 1), `{"email":"` + strings.Repeat("x", 5000) + `"}`} {
		c.want(raw("application/json", body), 400, "BAD_REQUEST")
	}
}

// Neither the database nor the logs may hold anything that signs someone in.
func TestSecretsAreNotKept(t *testing.T) {
	c := newConsole(t, "http://localhost:3000")
	cookie := c.setup()
	c.login(adminMail, "wrong password!")
	c.login(adminMail, goodPass)
	dump := queryStrings(t, connectAs(t, testURL), `SELECT s::text FROM sessions s WHERE tenant_id = $1
		UNION ALL SELECT u::text FROM users u WHERE tenant_id = $1 UNION ALL SELECT a::text FROM login_attempts a WHERE tenant_id = $1`, c.tenant)
	if len(dump) < 3 || c.logs.Len() == 0 {
		t.Fatalf("nothing to check: %q, %q", dump, c.logs)
	}
	all := strings.Join(dump, "\n") + c.logs.String()
	for name, secret := range map[string]string{"session token": cookie.Value, "password": goodPass, "wrong password": "wrong password!", "setup code": setupCode} {
		if strings.Contains(all, secret) {
			t.Errorf("the %s is stored or logged", name)
		}
	}
	if strings.Contains(c.logs.String(), adminMail) {
		t.Error("the email is logged")
	}
}
