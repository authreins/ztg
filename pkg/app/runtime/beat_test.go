package runtime

import (
	"context"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/authreins/ztg/internal/bus/redis"
	"github.com/authreins/ztg/internal/engine"
	"github.com/authreins/ztg/internal/policy"
	"github.com/authreins/ztg/pkg/contracts"
	"github.com/authreins/ztg/pkg/ext"
)

// nodes returns the runtimes that have served this tenant.
func (p *plane) nodes(c *customer) (mine []redis.Node) {
	p.Helper()
	all, err := p.bus.Nodes(p.Context())
	if err != nil {
		p.Fatal(err)
	}
	for _, n := range all {
		if _, ok := n.Tenants[c.id]; ok {
			mine = append(mine, n)
		}
	}
	return mine
}

func TestHeartbeat(t *testing.T) {
	p := newPlane(t)
	c, other := p.customer("acme"), p.customer("other")
	cfg := p.config()
	cfg.beatPause = 20 * time.Millisecond
	began := time.Now()
	var stops []func()
	for i := range 2 {
		url, stop := p.run(cfg)
		stops = append(stops, stop)
		p.ready(url)
		s := p.agent(url, c)
		go func() { p.call(s, "pay", map[string]any{"n": i}) }() // waits for a person
	}
	busy := contracts.TenantLoad{PolicyVersion: 1, Calls: 1, Waiting: 1}
	p.eventually("both runtimes say what they do", func() bool {
		n := p.nodes(c)
		return len(n) == 2 && n[0].Tenants[c.id] == busy && n[1].Tenants[c.id] == busy
	})
	for _, n := range p.nodes(c) {
		if n.Host == "" || n.StartedAt.Before(began.Add(-time.Second)) || n.StartedAt.After(time.Now()) || n.Age > 5*time.Second {
			t.Errorf("node = %+v", n)
		}
		if _, ok := n.Tenants[other.id]; ok {
			t.Error("a tenant without calls is loaded")
		}
	}
	p.publish(c, func(*policy.Source) {})
	p.eventually("they use the new policy", func() bool {
		n := p.nodes(c)
		return len(n) == 2 && n[0].Tenants[c.id].PolicyVersion == 2 && n[1].Tenants[c.id].PolicyVersion == 2
	})
	stops[0]()
	p.want("nodes after one has stopped", len(p.nodes(c)), 1)
	stops[1]()
	p.want("nodes after both have stopped", len(p.nodes(c)), 0)
}

// noAudit is a Redis that takes everything but audit events.
type noAudit struct{ engine.Bus }

func (noAudit) AppendAudit(context.Context, contracts.AuditEvent) error {
	return engine.ErrCoordUnavailable
}

func TestHeartbeatCountsDroppedAudits(t *testing.T) {
	p := newPlane(t)
	c := p.customer("acme")
	cfg := p.config()
	cfg.beatPause = 20 * time.Millisecond
	app, err := NewRuntimeApp(t.Context(), cfg, ext.Defaults().Runtime, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	app.gateway.Engine.Bus = noAudit{app.bus}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { defer app.Close(); done <- app.serve(ctx, l) }()
	url := "http://" + l.Addr().String()
	p.ready(url)
	status, said := p.call(p.agent(url, c), "look", nil)
	p.want("a read", []any{status, said}, []any{"", "did look"})
	p.eventually("the runtime reports the missing event", func() bool {
		n := p.nodes(c)
		return len(n) == 1 && n[0].Tenants[c.id].DroppedAudits == 1
	})
	stop()
	if err := <-done; err != nil {
		t.Error(err)
	}
}

// TestHeartbeatWithoutRedis makes sure that a runtime starts and stops all the same.
func TestHeartbeatWithoutRedis(t *testing.T) {
	p := newPlane(t)
	cfg := p.config()
	cfg.RedisURL = "redis://127.0.0.1:1/0"
	cfg.beatPause = time.Millisecond
	_, stop := p.run(cfg)
	time.Sleep(50 * time.Millisecond)
	ended := make(chan struct{})
	go func() { stop(); close(ended) }()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	select {
	case <-ended:
	case <-ctx.Done():
		t.Error("the runtime does not stop")
	}
}
