package control

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/authreins/ztg/internal/auth"
	"github.com/authreins/ztg/internal/auth/login"
	"github.com/authreins/ztg/internal/bus/redis"
	"github.com/authreins/ztg/internal/httpjson"
	"github.com/authreins/ztg/internal/proxy"
	"github.com/authreins/ztg/internal/secrets"
	"github.com/authreins/ztg/internal/store/postgres"
	"github.com/authreins/ztg/internal/tenant"
	"github.com/authreins/ztg/packs"
	"github.com/authreins/ztg/pkg/contracts"
	"github.com/authreins/ztg/pkg/ext"
)

const (
	// defaultSlug names the only tenant of a gateway with the local login.
	defaultSlug  = "default"
	shutdownTime = 10 * time.Second
)

// App is a management plane that is ready to run.
type App struct {
	cfg     Config
	log     *slog.Logger
	keys    auth.Keys
	store   *postgres.Store
	relay   *postgres.Relay
	bus     *redis.Bus
	sink    ext.AuditSink
	library packs.Library
	secrets secrets.Router
	// upstream connects to the connectors' servers.
	upstream *http.Client
	replica  string
	// singleTenant has the same meaning as in ext.ControlHooks.
	singleTenant bool
	handler      http.Handler
	// auth is who signs users in, for requests that run long enough to be checked again.
	auth ext.AuthProvider
	// stopping is closed when the server shuts down, so that open streams end.
	stopping chan struct{}
	streams  streamCount
	// verifying is held while a user has the audit log checked.
	verifying sync.Mutex
}

// NewControlApp migrates the database and wires the management plane. Several replicas may
// start at once. Redis may be down: changes then wait in Postgres until it is back. The
// caller must call Run or Close.
func NewControlApp(ctx context.Context, cfg Config, hooks ext.ControlHooks, log *slog.Logger) (*App, error) {
	if hooks.Auth == nil && !hooks.SingleTenant {
		return nil, errors.New("the local login serves one tenant only: set ControlHooks.Auth, or SingleTenant")
	}
	if cfg.AllowPrivateUpstreams && !hooks.SingleTenant {
		return nil, errors.New("ALLOW_PRIVATE_UPSTREAMS=true would let every tenant into the private network: turn it off")
	}
	passwords := postgres.Passwords{App: cfg.DatabasePassword, Relay: cfg.DatabasePassword}
	if err := postgres.Migrate(ctx, cfg.AdminDatabaseURL, passwords, time.Now()); err != nil {
		return nil, fmt.Errorf("migrate the database: %w", err)
	}
	app := &App{cfg: cfg, log: log, sink: hooks.AuditSink, singleTenant: hooks.SingleTenant, stopping: make(chan struct{})}
	if app.sink == nil {
		app.sink = ext.NoopAuditSink{}
	}
	if err := app.open(ctx, hooks); err != nil {
		app.Close()
		return nil, err
	}
	return app, nil
}

func (a *App) open(ctx context.Context, hooks ext.ControlHooks) error {
	var err error
	if a.keys, err = auth.DeriveKeys(a.cfg.MasterKey); err != nil {
		return err
	}
	if a.replica, err = os.Hostname(); err != nil {
		return err
	}
	if a.bus, err = redis.Open(a.cfg.RedisURL); err != nil {
		return err
	}
	if a.store, err = openStore(ctx, a.cfg); err != nil {
		return err
	}
	relayURL, err := roleURL(a.cfg, relayRole)
	if err != nil {
		return err
	}
	if a.relay, err = postgres.OpenRelay(ctx, relayURL); err != nil {
		return err
	}
	if a.library, err = packs.Load(); err != nil {
		return err
	}
	if a.secrets, err = secrets.NewRouter(ctx, hooks.SingleTenant); err != nil {
		a.log.WarnContext(ctx, "a secret provider is off", "error", err)
	}
	a.upstream = proxy.NewClient(a.cfg.AllowPrivateUpstreams)
	a.handler, err = a.routes(ctx, hooks)
	return err
}

func (a *App) routes(ctx context.Context, hooks ext.ControlHooks) (http.Handler, error) {
	origin, err := httpjson.Origin(a.cfg.PublicURL)
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	if hooks.Auth != nil {
		mux.Handle("GET /api/v1/auth/session", login.Require(hooks.Auth, a.store, a.log, http.HandlerFunc(login.ShowUser)))
		a.addAPI(mux, hooks.Auth, hooks)
		a.mountExtensions(mux, hooks.Auth, hooks)
		return httpjson.Protect(origin, mux)
	}
	local, err := a.localLogin(ctx)
	if err != nil {
		return nil, err
	}
	h, err := local.Handler()
	if err != nil {
		return nil, err
	}
	mux.Handle("/api/v1/auth/", h)
	a.addAPI(mux, local, hooks)
	a.mountExtensions(mux, local, hooks)
	return httpjson.Protect(origin, mux)
}

// localLogin also prints the setup code for as long as there is no user.
func (a *App) localLogin(ctx context.Context) (*login.Local, error) {
	id, err := defaultTenant(ctx, a.store)
	if err != nil {
		return nil, err
	}
	code, err := login.SetupCode(a.cfg.MasterKey, id)
	if err != nil {
		return nil, err
	}
	local, err := login.New(login.Config{
		Tenant: id, Store: a.store, SetupCode: code, PublicURL: a.cfg.PublicURL, Log: a.log, Now: time.Now, Cost: a.cfg.bcryptCost,
	})
	if err != nil {
		return nil, err
	}
	needed, err := local.NeedsSetup(ctx)
	if err != nil {
		return nil, fmt.Errorf("look for users: %w", err)
	}
	if needed {
		a.log.WarnContext(ctx, "there is no admin yet: open the console and enter the setup code", "url", a.cfg.PublicURL, "setup_code", code)
	}
	return local, nil
}

// Handler serves the API.
func (a *App) Handler() http.Handler { return a.handler }

// Close disconnects from Postgres and Redis. Run does this itself.
func (a *App) Close() {
	if a.relay != nil {
		a.relay.Close()
	}
	if a.store != nil {
		a.store.Close()
	}
	if a.bus != nil {
		_ = a.bus.Close()
	}
}

// Run serves and works in the background until ctx ends, and then lets the requests and the
// work in progress finish.
func (a *App) Run(ctx context.Context) error {
	defer a.Close()
	l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", a.cfg.ListenAddr)
	if err != nil {
		return err
	}
	return a.serve(ctx, l)
}

func (a *App) serve(ctx context.Context, l net.Listener) error {
	ctx, stop := context.WithCancel(ctx)
	wait := a.startWorkers(ctx)
	defer wait()
	defer stop()
	srv := &http.Server{
		Handler: a.handler, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute,
		ErrorLog: slog.NewLogLogger(a.log.Handler(), slog.LevelWarn),
	}
	srv.RegisterOnShutdown(func() { close(a.stopping) })
	served := make(chan error, 1)
	go func() { served <- srv.Serve(l) }()
	a.log.InfoContext(ctx, "listening", "addr", l.Addr().String())
	select {
	case err := <-served:
		return err
	case <-ctx.Done():
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTime)
	defer cancel()
	return srv.Shutdown(ctx)
}

// PublicKeys returns what a runtime needs to trust the ztg-control with this master key.
func PublicKeys(masterKey string) (string, error) {
	master, err := auth.ParseMasterKey(masterKey)
	if err != nil {
		return "", err
	}
	keys, err := auth.DeriveKeys(master)
	return keys.Public().String(), err
}

// MintToken makes a token for an agent of the local login's tenant. The token is not kept.
func MintToken(ctx context.Context, cfg Config, agent string, in TokenRequest) (token string, expires time.Time, err error) {
	err = onServer(ctx, cfg, func(ctx context.Context, a *App, id contracts.TenantID) error {
		t, err := a.newToken(ctx, id, agent, in, login.User{})
		token, expires = t.Token, t.ExpiresAt
		return err
	})
	return token, expires, err
}

// Simulate returns the same JSON as the API's policy/simulate, for the local login's tenant.
func Simulate(ctx context.Context, cfg Config, in SimulatedCall) (answer []byte, err error) {
	err = onServer(ctx, cfg, func(ctx context.Context, a *App, id contracts.TenantID) error {
		v, err := a.simulateCall(ctx, id, in)
		if err == nil {
			answer, err = json.Marshal(v, jsontext.WithIndent("  "))
		}
		return err
	})
	return answer, err
}

// onServer lets a command on the server use what needs only Postgres and the keys.
func onServer(ctx context.Context, cfg Config, do func(context.Context, *App, contracts.TenantID) error) error {
	a := &App{cfg: cfg}
	var err error
	if a.keys, err = auth.DeriveKeys(cfg.MasterKey); err != nil {
		return err
	}
	if a.library, err = packs.Load(); err != nil {
		return err
	}
	if a.store, err = openStore(ctx, cfg); err != nil {
		return err
	}
	defer a.Close()
	t, err := a.store.LookupTenant(ctx, defaultSlug)
	if errors.Is(err, postgres.ErrTenantNotFound) {
		return errors.New("there is no tenant yet: start ztg-control first")
	}
	if err != nil {
		return err
	}
	err = do(tenant.NewContext(ctx, t.ID), a, t.ID)
	if p, ok := errors.AsType[*httpjson.Problem](err); ok {
		return errors.New(p.Message) // the code is for programs
	}
	return err
}

// ResetPassword gives a user of the local login a new random password and returns it. It
// ends their sessions and lets them sign in again after too many tries.
func ResetPassword(ctx context.Context, cfg Config, email string) (string, error) {
	store, err := openStore(ctx, cfg)
	if err != nil {
		return "", err
	}
	defer store.Close()
	t, err := store.LookupTenant(ctx, defaultSlug)
	if err != nil {
		return "", err
	}
	return login.ResetPassword(tenant.NewContext(ctx, t.ID), store, email, cfg.bcryptCost)
}

func openStore(ctx context.Context, cfg Config) (*postgres.Store, error) {
	u, err := roleURL(cfg, appRole)
	if err != nil {
		return nil, err
	}
	return postgres.Open(ctx, u)
}

// defaultTenant finds the only tenant, and creates it on the first start.
func defaultTenant(ctx context.Context, store *postgres.Store) (contracts.TenantID, error) {
	t, err := store.LookupTenant(ctx, defaultSlug)
	if errors.Is(err, postgres.ErrTenantNotFound) {
		// If another replica was faster, use the tenant that it created.
		if _, err := store.CreateTenant(ctx, defaultSlug, "Default"); err != nil && !errors.Is(err, postgres.ErrSlugTaken) {
			return contracts.TenantID{}, err
		}
		t, err = store.LookupTenant(ctx, defaultSlug)
	}
	if err != nil {
		return contracts.TenantID{}, err
	}
	if t.Status != "active" {
		return contracts.TenantID{}, fmt.Errorf("the tenant %q is %s", t.Slug, t.Status)
	}
	return t.ID, nil
}
