package control

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/authreins/ztg/internal/auth/login"
	"github.com/authreins/ztg/internal/store/postgres"
	"github.com/authreins/ztg/internal/tenant"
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
	store   *postgres.Store
	handler http.Handler
}

// NewControlApp migrates the database and wires the management plane. Several replicas may
// start at once. The caller must call Run or Close.
func NewControlApp(ctx context.Context, cfg Config, hooks ext.ControlHooks, log *slog.Logger) (*App, error) {
	if hooks.Auth == nil && !hooks.SingleTenant {
		return nil, errors.New("the local login serves one tenant only: set ControlHooks.Auth, or SingleTenant")
	}
	passwords := postgres.Passwords{App: cfg.DatabasePassword, Relay: cfg.DatabasePassword}
	if err := postgres.Migrate(ctx, cfg.AdminDatabaseURL, passwords, time.Now()); err != nil {
		return nil, fmt.Errorf("migrate the database: %w", err)
	}
	store, err := openStore(ctx, cfg)
	if err != nil {
		return nil, err
	}
	app := &App{cfg: cfg, log: log, store: store}
	if app.handler, err = app.routes(ctx, hooks); err != nil {
		app.Close()
		return nil, err
	}
	return app, nil
}

func (a *App) routes(ctx context.Context, hooks ext.ControlHooks) (http.Handler, error) {
	mux := http.NewServeMux()
	if hooks.Auth != nil {
		mux.Handle("GET /api/v1/auth/session", login.Require(hooks.Auth, a.store, a.log, http.HandlerFunc(login.ShowUser)))
		return mux, nil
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
	return mux, nil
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

// Close disconnects from the database. Run does this itself.
func (a *App) Close() { a.store.Close() }

// Run serves until ctx ends, and then lets the requests in progress finish.
func (a *App) Run(ctx context.Context) error {
	defer a.Close()
	l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", a.cfg.ListenAddr)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler: a.handler, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute,
		ErrorLog: slog.NewLogLogger(a.log.Handler(), slog.LevelWarn),
	}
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
