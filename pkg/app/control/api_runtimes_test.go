package control

import (
	"fmt"
	"strings"
	"testing"
	"time"

	goredis "github.com/redis/go-redis/v9"

	"github.com/authreins/ztg/internal/bus/redis"
	"github.com/authreins/ztg/pkg/contracts"
	"github.com/authreins/ztg/pkg/ext"
)

func TestRuntimes(t *testing.T) {
	c := newConsole(idleGateway(t))
	find := func(c *console, id contracts.NodeID) body {
		t.Helper()
		for _, r := range c.ok("GET", "runtimes", nil)["runtimes"].([]any) {
			if r := r.(body); r["id"] == id.String() {
				return r
			}
		}
		return nil
	}
	stranger := contracts.NewTenantID()
	n := contracts.RuntimeNode{
		ID: contracts.NewNodeID(), Host: "host-1", Version: "v1.2.3", StartedAt: time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC),
		Tenants: map[contracts.TenantID]contracts.TenantLoad{c.id: {PolicyVersion: 3, Calls: 2, Waiting: 1, DroppedAudits: 4}, stranger: {PolicyVersion: 777}},
		Log:     []contracts.LogLine{{Level: "INFO", Message: "listening"}},
	}
	n.Log[0].Node = n.ID
	fresh := contracts.RuntimeNode{ID: contracts.NewNodeID(), Tenants: map[contracts.TenantID]contracts.TenantLoad{stranger: {PolicyVersion: 777}}}
	for _, n := range []contracts.RuntimeNode{n, fresh} {
		if err := c.api.bus.Beat(t.Context(), n); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.app.bus.Leave(c.ctx, n.ID) })
	}
	c.want("a runtime", find(c, n.ID), body{
		"id": n.ID, "host": "host-1", "version": "v1.2.3", "started_at": "2026-12-28T12:00:00Z", "online": true, "last_seen_seconds_ago": 0,
		"policy_version": 3, "calls": 2, "waiting": 1, "dropped_audits": 4,
		"log": []any{body{"time": "0001-01-01T00:00:00Z", "level": "INFO", "message": "listening", "node": n.ID}},
	})
	c.want("one that only others use", []any{find(c, fresh.ID)["policy_version"], find(c, fresh.ID)["online"]}, []any{0, true})
	if status, out := c.call("viewer", "GET", "runtimes", nil); status != 200 || strings.Contains(fmt.Sprint(out), stranger.String()) || strings.Contains(fmt.Sprint(out), "777") {
		t.Errorf("a viewer gets %d %v", status, out)
	}

	options, err := redis.ParseURL(c.cfg.RedisURL)
	if err != nil {
		t.Fatal(err)
	}
	rdb := goredis.NewClient(options)
	defer func() { _ = rdb.Close() }()
	for ago, online := range map[time.Duration]bool{25 * time.Second: true, 40 * time.Second: false} {
		if err := rdb.HPExpire(t.Context(), "ztg:runtime:nodes", time.Hour-ago, n.ID.String()).Err(); err != nil {
			t.Fatal(err)
		}
		if got := find(c, n.ID); got["online"] != online || got["last_seen_seconds_ago"].(float64) < ago.Seconds() || got["last_seen_seconds_ago"].(float64) > ago.Seconds()+5 {
			t.Errorf("not heard of for %s = %v", ago, got)
		}
	}

	shared := newConsole(c.gateway, func(_ *Config, h *ext.ControlHooks) { h.SingleTenant = false })
	if got := find(shared, n.ID); got["host"] != nil || got["log"] != nil || got["version"] != "v1.2.3" {
		t.Errorf("with several tenants = %v", got)
	}

	down := newConsole(c.gateway, func(cfg *Config, _ *ext.ControlHooks) { cfg.RedisURL = "redis://127.0.0.1:1/0" })
	down.refused("viewer", "GET", "runtimes", nil, 503, "COORD_UNAVAILABLE")
}
