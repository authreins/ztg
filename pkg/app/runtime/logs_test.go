package runtime

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/authreins/ztg/internal/bus/redis"
	"github.com/authreins/ztg/internal/engine"
	"github.com/authreins/ztg/pkg/contracts"
	"github.com/authreins/ztg/pkg/ext"
)

func TestLogLines(t *testing.T) {
	tenant := contracts.NewTenantID().String()
	private := &net.OpError{Op: "read", Net: "tcp", Source: &net.TCPAddr{IP: net.IPv4(10, 1, 2, 3), Port: 5}, Addr: &net.TCPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 443}, Err: errors.New("reset")}
	for name, c := range map[string]struct {
		log  func(*slog.Logger)
		want string // level, message and attributes, if it is the tenant's
	}{
		"plain":          {func(l *slog.Logger) { l.Warn("m", "tenant", tenant, "tool", "pay", "status", 502) }, "WARN m map[status:502 tool:pay]"},
		"with":           {func(l *slog.Logger) { l.With("tenant", tenant, "tool", "pay").Error("m", "n", 1) }, "ERROR m map[n:1 tool:pay]"},
		"grouped":        {func(l *slog.Logger) { l.With("tenant", tenant).WithGroup("a").With("b", 1).Info("m", "c", 2) }, "INFO m map[a.b:1 a.c:2]"},
		"nothing":        {func(l *slog.Logger) { l.Info("m", "tenant", tenant, "error", nil) }, "INFO m map[]"},
		"no tenant":      {func(l *slog.Logger) { l.Info("m", "tool", "pay") }, ""},
		"bad tenant":     {func(l *slog.Logger) { l.Info("m", "tenant", "acme") }, ""},
		"another tenant": {func(l *slog.Logger) { l.WithGroup("a").Info("m", "tenant", tenant) }, ""},
		"labeled": {func(l *slog.Logger) {
			l.Info("m", "tenant", tenant, "api_key", "abc", "error", errors.New("password=hunter2 failed"))
		}, "INFO m map[api_key:[REDACTED] error:[REDACTED] failed]"},
		"known format": {func(l *slog.Logger) { l.Info("for a@example.com", "tenant", tenant, "x", "sk_live_abc") }, "INFO for [REDACTED] map[x:[REDACTED]]"},
		"stack":        {func(l *slog.Logger) { l.Info("m", "tenant", tenant, "stack", "goroutine 1") }, "INFO m map[]"},
		"Redis": {func(l *slog.Logger) {
			l.Info("m", "tenant", tenant, "error", fmt.Errorf("%w: dial tcp 10.0.0.9:6379", engine.ErrCoordUnavailable))
		}, "INFO m map[error:" + engine.ErrCoordUnavailable.Error() + "]"},
		"name server": {func(l *slog.Logger) {
			l.Info("m", "tenant", tenant, "error", fmt.Errorf("x: %w", &net.DNSError{Err: "no such host", Name: "a.test", Server: "10.0.0.2:53"}))
		}, "INFO m map[error:x: lookup a.test: no such host]"},
		"own address": {func(l *slog.Logger) { l.Info("m", "tenant", tenant, "error", private) }, "INFO m map[error:read tcp 1.1.1.1:443: reset]"},
	} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			l := newLogs()
			c.log(slog.New(logHandler{Handler: slog.NewTextHandler(&out, nil), logs: l}))
			got := ""
			if len(l.queue) == 1 {
				e := <-l.queue
				if e.Tenant.String() != tenant || e.Line.Node != l.node || time.Since(e.Line.Time) > time.Minute || e.Line.Time.Location() != time.UTC {
					t.Errorf("line = %+v", e)
				}
				got = fmt.Sprintf("%s %s %v", e.Line.Level, e.Line.Message, e.Line.Attrs)
			}
			if got != c.want || (len(l.latest()) == 1) != (c.want == "") {
				t.Errorf("the tenant gets %q, want %q; the runtime's own are %v", got, c.want, l.latest())
			}
			var plain bytes.Buffer
			c.log(slog.New(slog.NewTextHandler(&plain, nil)))
			_, got, _ = strings.Cut(out.String(), " ") // without the time
			if _, want, _ := strings.Cut(plain.String(), " "); got != want {
				t.Errorf("the usual output = %q, want %q", got, want)
			}
		})
	}
}

func TestLogLimits(t *testing.T) {
	var out bytes.Buffer
	l := newLogs()
	log := slog.New(logHandler{Handler: slog.NewTextHandler(&out, &slog.HandlerOptions{Level: slog.LevelError}), logs: l})
	log.Debug("too detailed")
	slog.New(logHandler{Handler: slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelDebug}), logs: l}).Debug("too detailed")
	if own := l.latest(); len(own) != 0 {
		t.Errorf("the console gets %v", own)
	}
	for i := range ownLines + 5 {
		log.Info(fmt.Sprint(i))
	}
	if own := l.latest(); len(own) != ownLines || own[0].Message != "5" || own[ownLines-1].Message != "24" {
		t.Errorf("the runtime's own lines = %v", own)
	}
	if out.Len() != 0 {
		t.Errorf("the output has lines below its level: %s", out.String())
	}
	mine := log.With("tenant", contracts.NewTenantID().String())
	mine.Info(strings.Repeat("é", maxLogText), "x", strings.Repeat("y", maxLogText+1), "fits", strings.Repeat("z", maxLogText))
	line := (<-l.queue).Line
	if line.Message != strings.Repeat("é", maxLogText/2)+"…" || line.Attrs["x"] != strings.Repeat("y", maxLogText)+"…" || line.Attrs["fits"] != strings.Repeat("z", maxLogText) {
		t.Errorf("a long line = %+v", line)
	}
	mine.Info(strings.Repeat("a", 501), "x", "x"+strings.Repeat("é", maxLogText)) // cut inside a letter
	if line := (<-l.queue).Line; line.Attrs["x"] != "x"+strings.Repeat("é", 249)+"…" {
		t.Errorf("cut inside a letter = %q", line.Attrs["x"])
	}
	for range logQueue + 3 {
		mine.Info("x") // must not wait
	}
	if n := l.lost.Load(); n != 3 {
		t.Errorf("%d lines are lost, want 3", n)
	}
}

// messages returns the text of a tenant's log.
func (p *plane) messages(c *customer) (all []string) {
	p.Helper()
	entries, err := p.bus.Logs(p.Context(), c.id, "", 5000)
	if err != nil {
		p.Fatal(err)
	}
	for _, e := range entries {
		all = append(all, e.Message)
	}
	return all
}

func TestLogsReachTheConsole(t *testing.T) {
	p := newPlane(t)
	c, other := p.customer("acme"), p.customer("other")
	cfg := p.config()
	cfg.beatPause = 20 * time.Millisecond
	url, stop := p.run(cfg)
	p.ready(url)
	p.call(p.agent(url, other), "look", nil)
	s := p.agent(url, c)
	p.shop.Close()
	status, _ := p.call(s, "look", nil)
	p.want("the answer", status, contracts.StatusUpstreamUnavailable)
	p.eventually("the console has the reason", func() bool { return len(p.messages(c)) > 0 && len(p.nodes(c)) == 1 })
	entries, err := p.bus.Logs(t.Context(), c.id, "", 100)
	if err != nil {
		t.Fatal(err)
	}
	e, n := entries[len(entries)-1], p.nodes(c)[0]
	p.want("line", []any{e.Level, e.Message, e.Attrs, e.Node}, []any{"WARN", "tools_unavailable", map[string]string{"connector": "shop", "error": "The server cannot be reached."}, n.ID})
	p.want("the other tenant's log", p.messages(other), []string{})
	p.want("what the runtime says about itself", []any{n.Log[0].Message, n.Log[0].Node}, []any{"listening", n.ID})
	if _, err := p.client(url, c, "not-a-token"); err == nil {
		t.Error("a bad token was accepted")
	}
	p.eventually("the operator sees the refused agent", func() bool {
		log := p.nodes(c)[0].Log
		return log[len(log)-1].Message == "agent_refused"
	})
	stop()
}

// TestLogsAtTheEnd makes sure that what goes wrong around a shutdown is not lost.
func TestLogsAtTheEnd(t *testing.T) {
	for _, during := range []bool{false, true} {
		t.Run(fmt.Sprintf("during=%t", during), func(t *testing.T) {
			p := newPlane(t)
			c := p.customer("acme")
			app, err := NewRuntimeApp(t.Context(), p.config(), ext.Defaults().Runtime, slog.New(slog.DiscardHandler))
			if err != nil {
				t.Fatal(err)
			}
			defer app.Close()
			l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			ctx, stop := context.WithCancel(t.Context())
			defer stop()
			fail := func() {
				for range 2*logBatch + 1 {
					app.log.Error("x", "tenant", c.id.String())
				}
			}
			if during {
				app.handler = http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
					stop()
					time.Sleep(300 * time.Millisecond) // until the shutdown is under way
					fail()
				})
				go func() {
					if res, err := http.Get("http://" + l.Addr().String()); err == nil {
						_ = res.Body.Close()
					}
				}()
			} else {
				fail()
				stop()
			}
			if err := app.serve(ctx, l); err != nil {
				t.Fatal(err)
			}
			p.want("lines", len(p.messages(c)), 2*logBatch+1)
		})
	}
}

func TestLogsWaitForRedis(t *testing.T) {
	p := newPlane(t)
	c := p.customer("acme")
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := l.Addr().String()
	_ = l.Close() // Redis is down
	bus, err := redis.Open("redis://" + address + "/" + redisURL()[strings.LastIndex(redisURL(), "/")+1:])
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = bus.Close() }()

	lines := newLogs()
	log := slog.New(logHandler{Handler: slog.DiscardHandler, logs: lines})
	for range logQueue + 2 {
		log.Info("kept", "tenant", c.id.String())
	}
	failed := make(chan error, 100)
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		lines.send(ctx, bus, log, func(_ context.Context, err error) { failed <- err })
	}()
	if err := <-failed; !errors.Is(err, engine.ErrCoordUnavailable) {
		t.Errorf("without Redis = %v", err)
	}
	if l, err = net.Listen("tcp", address); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	go func() {
		for {
			from, err := l.Accept()
			if err != nil {
				return
			}
			to, err := net.Dial("tcp", p.rdb.Options().Addr)
			if err != nil {
				_ = from.Close()
				return
			}
			go func() { _, _ = io.Copy(to, from); _ = to.Close() }()
			go func() { _, _ = io.Copy(from, to); _ = from.Close() }()
		}
	}()
	p.eventually("Redis has the lines", func() bool { return len(p.messages(c)) == logQueue })
	stop()
	<-done
	own := lines.latest()
	p.want("the lost ones", []any{len(own), own[0].Message, own[0].Attrs["count"]}, []any{1, "log_lines_lost", 2})
}

// TestLogsStopWithoutRedis makes sure that lines nobody takes do not hold up a shutdown.
func TestLogsStopWithoutRedis(t *testing.T) {
	bus, err := redis.Open("redis://127.0.0.1:1/0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = bus.Close() }()
	lines := newLogs()
	log := slog.New(logHandler{Handler: slog.DiscardHandler, logs: lines})
	for range logQueue {
		log.Info("x", "tenant", contracts.NewTenantID().String())
	}
	ctx, stop := context.WithCancel(t.Context())
	stop()
	tries := 0
	lines.send(ctx, bus, log, func(context.Context, error) { tries++ })
	if tries != 1 {
		t.Errorf("%d tries", tries)
	}
}
