package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/authreins/ztg/internal/audit"
	"github.com/authreins/ztg/internal/bus/redis"
	"github.com/authreins/ztg/internal/engine"
	"github.com/authreins/ztg/pkg/contracts"
)

const (
	// logQueue is how many lines wait while Redis is slow or down. Later ones are lost, but
	// only for the console: the runtime's own output has them all.
	logQueue = 1000
	logBatch = 100
	// ownLines is how many of the lines that belong to no tenant go along with a heartbeat.
	ownLines = 20
	// maxLogText is for each value of a line, in bytes.
	maxLogText = 500
)

// logs collects what the runtime logs, for the console. A line with a tenant goes to the log of
// that tenant. One without is about the runtime itself, or about a caller that is not known yet,
// and only whoever runs the gateway may see it.
//
// shortcut: all tenants share the queue, revisit when one that causes many errors makes others
// lose lines.
type logs struct {
	node  contracts.NodeID
	queue chan redis.TenantLog
	lost  atomic.Int64

	mu  sync.Mutex
	own []contracts.LogLine
}

func newLogs() *logs {
	return &logs{node: contracts.NewNodeID(), queue: make(chan redis.TenantLog, logQueue)}
}

// latest returns the runtime's own last lines.
func (l *logs) latest() []contracts.LogLine {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.own)
}

// add never waits, because calls would wait with it.
func (l *logs) add(r slog.Record, attrs []slog.Attr) {
	line := contracts.LogLine{Time: r.Time.UTC(), Level: r.Level.String(), Message: cut(audit.RedactString(r.Message)), Node: l.node}
	values := map[string]any{}
	for _, a := range attrs {
		flatten(values, "", a)
	}
	name, _ := values["tenant"].(string)
	tenant, err := contracts.ParseTenantID(name)
	if err == nil {
		delete(values, "tenant") // the log is the tenant's already
	}
	delete(values, "stack") // too long, and of use only next to the source code
	// Redaction goes first: half a key may not look like one.
	if data, err := audit.Redact(values); err == nil && json.Unmarshal(data, &line.Attrs) == nil {
		for k, v := range line.Attrs {
			line.Attrs[k] = cut(v)
		}
	}
	if err != nil {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.own = append(l.own[max(0, len(l.own)+1-ownLines):], line)
		return
	}
	select {
	case l.queue <- redis.TenantLog{Tenant: tenant, Line: line}:
	default:
		l.lost.Add(1)
	}
}

func flatten(values map[string]any, prefix string, a slog.Attr) {
	v := a.Value.Resolve()
	if v.Kind() == slog.KindGroup {
		if a.Key != "" {
			prefix += a.Key + "."
		}
		for _, in := range v.Group() {
			flatten(values, prefix, in)
		}
		return
	}
	if err, ok := v.Any().(error); ok {
		values[prefix+a.Key] = explain(err)
	} else if v.Any() != nil {
		values[prefix+a.Key] = v.String()
	}
}

// explain leaves out the addresses of the gateway's own servers, which are none of a tenant's
// business.
func explain(err error) string {
	if errors.Is(err, engine.ErrCoordUnavailable) {
		return engine.ErrCoordUnavailable.Error()
	}
	text := err.Error()
	if e, ok := errors.AsType[*net.DNSError](err); ok && e.Server != "" {
		text = strings.ReplaceAll(text, " on "+e.Server, "")
	}
	if e, ok := errors.AsType[*net.OpError](err); ok && e.Source != nil {
		text = strings.ReplaceAll(text, " "+e.Source.String()+"->", " ")
	}
	return text
}

func cut(s string) string {
	if len(s) <= maxLogText {
		return s
	}
	return strings.ToValidUTF8(s[:maxLogText], "") + "…"
}

// send brings the lines to Redis until ctx ends, and then those that are left.
func (l *logs) send(ctx context.Context, bus *redis.Bus, log *slog.Logger, failed func(context.Context, error)) {
	for {
		batch := l.next(ctx)
		if batch == nil {
			return
		}
		for {
			one, cancel := context.WithTimeout(context.WithoutCancel(ctx), beatTime)
			err := bus.AppendLogs(one, batch)
			cancel()
			if err != nil {
				failed(ctx, err)
			}
			if !errors.Is(err, engine.ErrCoordUnavailable) {
				break
			}
			if ctx.Err() != nil {
				return
			}
			pause(ctx, retryPause)
		}
		if n := l.lost.Swap(0); n > 0 {
			log.WarnContext(ctx, "log_lines_lost", "count", n)
		}
	}
}

// next waits for lines. It returns nil if ctx has ended and none are left.
func (l *logs) next(ctx context.Context) (batch []redis.TenantLog) {
	select {
	case line := <-l.queue:
		batch = append(batch, line)
	case <-ctx.Done():
	}
	for len(batch) < logBatch {
		select {
		case line := <-l.queue:
			batch = append(batch, line)
		default:
			return batch
		}
	}
	return batch
}

// logHandler writes each line as before, and gives a copy to logs.
type logHandler struct {
	slog.Handler
	logs   *logs
	attrs  []slog.Attr
	groups []string
}

func (h logHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return level >= slog.LevelInfo || h.Handler.Enabled(ctx, level)
}

func (h logHandler) Handle(ctx context.Context, r slog.Record) error {
	if r.Level >= slog.LevelInfo {
		var own []slog.Attr
		r.Attrs(func(a slog.Attr) bool { own = append(own, a); return true })
		h.logs.add(r, append(slices.Clip(h.attrs), h.grouped(own)...))
	}
	if !h.Handler.Enabled(ctx, r.Level) {
		return nil
	}
	return h.Handler.Handle(ctx, r)
}

func (h logHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	h.attrs = append(slices.Clip(h.attrs), h.grouped(attrs)...)
	h.Handler = h.Handler.WithAttrs(attrs)
	return h
}

func (h logHandler) WithGroup(name string) slog.Handler {
	h.groups = append(slices.Clip(h.groups), name)
	h.Handler = h.Handler.WithGroup(name)
	return h
}

func (h logHandler) grouped(attrs []slog.Attr) []slog.Attr {
	for _, name := range slices.Backward(h.groups) {
		attrs = []slog.Attr{{Key: name, Value: slog.GroupValue(attrs...)}}
	}
	return attrs
}
