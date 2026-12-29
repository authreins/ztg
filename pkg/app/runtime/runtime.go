package runtime

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/authreins/ztg/internal/bus/redis"
	"github.com/authreins/ztg/internal/engine"
	"github.com/authreins/ztg/internal/proxy"
	"github.com/authreins/ztg/internal/secrets"
	"github.com/authreins/ztg/pkg/contracts"
	"github.com/authreins/ztg/pkg/ext"
)

// shutdownTime lets a call finish that has just been sent, and be settled.
const shutdownTime = engine.DefaultCallTimeout + 10*time.Second

// App is a runtime that is ready to run.
type App struct {
	cfg     Config
	log     *slog.Logger
	logs    *logs
	bus     *redis.Bus
	state   *state
	gateway *proxy.Gateway
	handler http.Handler
}

// NewRuntimeApp wires the runtime plane. Redis may be down: agents are then refused until it is
// back. The caller must call Run or Close.
func NewRuntimeApp(ctx context.Context, cfg Config, hooks ext.RuntimeHooks, log *slog.Logger) (*App, error) {
	if cfg.AllowPrivateUpstreams && !hooks.SingleTenant {
		return nil, errors.New("ALLOW_PRIVATE_UPSTREAMS=true would let every tenant into the private network: turn it off")
	}
	lines := newLogs()
	log = slog.New(logHandler{Handler: log.Handler(), logs: lines})
	bus, err := redis.Open(cfg.RedisURL)
	if err != nil {
		return nil, err
	}
	router, err := secrets.NewRouter(ctx, hooks.SingleTenant)
	if err != nil {
		log.WarnContext(ctx, "a secret provider is off", "error", err)
	}
	s := &state{
		bus: bus, policyKey: cfg.Keys.Policy.Key(), secrets: router, revocations: engine.NewRevocations(), log: log,
		listening: make(chan struct{}), tenants: map[contracts.TenantID]*tenant{},
	}
	g := &proxy.Gateway{
		Engine: &engine.Engine{
			Bus: bus, Policy: s.current, Revocations: s.revocations, PermitKey: cfg.Keys.HITL, Log: log, Now: time.Now,
			Hold: cmp.Or(cfg.hold, engine.DefaultHold), ApprovalTTL: engine.DefaultApprovalTTL, CallTimeout: engine.DefaultCallTimeout, MaxHeld: engine.DefaultMaxHeld,
		},
		TokenKey: cfg.Keys.JWT, Policy: s.policyOf, Secrets: router, Client: proxy.NewClient(cfg.AllowPrivateUpstreams), Log: log, Now: time.Now,
		MaxCalls: proxy.DefaultMaxCalls, Heartbeat: proxy.DefaultHeartbeat,
	}
	mux := http.NewServeMux()
	mux.Handle("/t/", g.Handler())
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		if !s.ready() {
			http.Error(w, "starting", http.StatusServiceUnavailable)
		}
	})
	return &App{cfg: cfg, log: log, logs: lines, bus: bus, state: s, gateway: g, handler: mux}, nil
}

// Close disconnects from Redis. Run does this itself.
func (a *App) Close() { _ = a.bus.Close() }

// Run serves until ctx ends. Calls that wait for a person then end with PENDING_APPROVAL, and
// writes that are on their way are finished.
func (a *App) Run(ctx context.Context) error {
	defer a.Close()
	l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", a.cfg.ListenAddr)
	if err != nil {
		return err
	}
	return a.serve(ctx, l)
}

func (a *App) serve(ctx context.Context, l net.Listener) error {
	// The log goes on until everything else has stopped.
	var sending sync.WaitGroup
	logging, quiet := context.WithCancel(context.WithoutCancel(ctx))
	sending.Go(func() { a.logs.send(logging, a.bus, a.log, a.state.quietLog("stream", "logs")) })
	defer sending.Wait()
	defer quiet()
	ctx, stop := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Go(func() { a.state.follow(ctx) })
	wg.Go(func() { a.state.poll(ctx, cmp.Or(a.cfg.pollPause, pollPause)) })
	wg.Go(func() { a.beat(ctx, cmp.Or(a.cfg.beatPause, beatPause)) })
	defer wg.Wait()
	defer stop()
	srv := &http.Server{
		Handler: a.handler, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute,
		ErrorLog: slog.NewLogLogger(a.log.Handler(), slog.LevelWarn),
	}
	srv.RegisterOnShutdown(a.gateway.Stop)
	served := make(chan error, 1)
	go func() { served <- srv.Serve(l) }()
	a.log.InfoContext(ctx, "listening", "addr", l.Addr().String())
	select {
	case err := <-served:
		return err
	case <-ctx.Done():
	}
	last, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTime)
	defer cancel()
	err := srv.Shutdown(last)
	// Shutdown waits for requests. A call can outlive its request once the client is gone, unless
	// the SDK waits as well, which it does not promise.
	settled := make(chan struct{})
	go func() { a.gateway.Wait(); close(settled) }()
	select {
	case <-settled:
		return err
	case <-last.Done():
		return errors.Join(err, errors.New("some calls did not finish in time; their outcome is in doubt"))
	}
}
