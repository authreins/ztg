package control

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/authreins/ztg/internal/bus/redis"
	"github.com/authreins/ztg/pkg/contracts"
	"github.com/authreins/ztg/pkg/ext"
)

// liveView is a browser that listens to the stream.
type liveView struct {
	*testing.T
	lines chan string
}

// serveAPI starts a real server, because the recorder cannot stream.
func (c *console) serveAPI() string {
	c.Helper()
	srv := httptest.NewServer(c.api.Handler())
	c.Cleanup(srv.Close)
	return srv.URL
}

// watch opens the stream of the audit log and waits until it has begun.
func (c *console) watch(url, user, query, lastID string) *liveView {
	c.Helper()
	return c.watchStream(url, "live", user, query, lastID)
}

func (c *console) watchStream(url, stream, user, query, lastID string) *liveView {
	c.Helper()
	ctx, cancel := context.WithCancel(c.Context())
	c.Cleanup(cancel)
	r, err := http.NewRequestWithContext(ctx, "GET", url+"/api/v1/stream/"+stream+query, nil)
	if err != nil {
		c.Fatal(err)
	}
	r.Header.Set("X-User", user)
	if lastID != "" {
		r.Header.Set("Last-Event-ID", lastID)
	}
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		c.Fatal(err)
	}
	c.Cleanup(func() { _ = res.Body.Close() })
	if res.StatusCode != 200 || res.Header.Get("Content-Type") != "text/event-stream" || res.Header.Get("Cache-Control") != "no-store, no-transform" || res.Header.Get("X-Accel-Buffering") != "no" {
		c.Fatalf("stream = %d %v", res.StatusCode, res.Header)
	}
	v := &liveView{c.T, make(chan string, 10_000)}
	go func() {
		defer close(v.lines)
		for s := bufio.NewScanner(res.Body); s.Scan(); {
			v.lines <- s.Text()
		}
	}()
	if got := v.line() + v.line(); got != "retry: 1000" {
		c.Fatalf("the stream begins with %q", got)
	}
	return v
}

func (v *liveView) line() string {
	v.Helper()
	select {
	case s, ok := <-v.lines:
		if !ok {
			v.Fatal("the stream ended")
		}
		return s
	case <-time.After(10 * time.Second):
		v.Fatal("the stream is silent")
	}
	return ""
}

// event returns the next event, and checks that its ID is its sequence number.
func (v *liveView) event() (seq int, e body) {
	v.Helper()
	id, e := v.next("audit")
	seq, err := strconv.Atoi(id)
	if err != nil || e["seq"] != float64(seq) {
		v.Fatalf("id = %q, seq = %v", id, e["seq"])
	}
	return seq, e
}

func (v *liveView) next(want string) (id string, e body) {
	v.Helper()
	line := v.line()
	for ; line == "" || strings.HasPrefix(line, ":"); line = v.line() {
	}
	id, ok := strings.CutPrefix(line, "id: ")
	kind := v.line()
	data, ok2 := strings.CutPrefix(v.line(), "data: ")
	if !ok || !ok2 || kind != "event: "+want || v.line() != "" {
		v.Fatalf("not an event: %q %q %q", line, kind, data)
	}
	if err := json.Unmarshal([]byte(data), &e); err != nil {
		v.Fatal(err)
	}
	return id, e
}

func (v *liveView) wantSeqs(want ...int) {
	v.Helper()
	for _, w := range want {
		if got, _ := v.event(); got != w {
			v.Fatalf("event %d, want %d", got, w)
		}
	}
}

// ends waits until the server closes the stream.
func (v *liveView) ends() {
	v.Helper()
	for end := time.After(10 * time.Second); ; {
		select {
		case _, ok := <-v.lines:
			if !ok {
				return
			}
		case <-end:
			v.Fatal("the stream goes on")
		}
	}
}

func TestLiveStream(t *testing.T) {
	c := newConsole(idleGateway(t))
	url := c.serveAPI()
	empty := c.watch(url, "viewer", "", "")
	asked := c.asked(time.Hour)
	_, first := empty.event()
	c.want("an event", first, c.ok("GET", "audit", nil)["events"].([]any)[0])
	c.save(c.event())
	empty.wantSeqs(2)

	latest := c.watch(url, "viewer", "", "")
	fromTwo := c.watch(url, "viewer", "?after=1", "")
	resumed := c.watch(url, "viewer", "?after=0", "1") // what the browser has seen counts more
	fromStart := c.watch(url, "viewer", "?after=0", "")
	restored := c.watch(url, "viewer", "", "99") // from before the database was restored
	fromTwo.wantSeqs(2)
	resumed.wantSeqs(2)
	fromStart.wantSeqs(1, 2)
	if status, out := c.call("approver", "POST", "approvals/"+asked.Approval.ID.String()+"/decide", body{"approve": true}); status != 204 {
		t.Fatal(status, out)
	}
	for _, v := range []*liveView{empty, latest, fromTwo, resumed, fromStart, restored} {
		seq, e := v.event()
		if seq != 3 || e["decided_by"] != "approver@example.com" || field(e, "event", "approval", "state") != "APPROVED" {
			t.Errorf("event %d = %v, want the decision", seq, e)
		}
	}

	other, err := c.app.store.CreateTenant(t.Context(), "other", "Other")
	if err != nil {
		t.Fatal(err)
	}
	c.addUser("stranger", other, "admin")
	stranger := c.watch(url, "stranger", "?after=0", "")
	c.save(c.event())
	latest.wantSeqs(4)
	time.Sleep(2 * livePause)
	select {
	case line := <-stranger.lines:
		t.Errorf("another tenant sees %q", line)
	default:
	}

	for _, bad := range []string{"x", "-1", "1.5"} {
		c.refused("viewer", "GET", "stream/live?after="+bad, nil, 422, "INVALID")
	}
	c.refused("nobody", "GET", "stream/live", nil, 401, "UNAUTHENTICATED")
}

func TestLiveStreamAfterALongAbsence(t *testing.T) {
	c := newConsole(idleGateway(t))
	for range liveBacklog + 3 {
		c.save(c.event())
	}
	v := c.watch(c.serveAPI(), "viewer", "?after=1", "")
	for i := range liveBacklog {
		v.wantSeqs(4 + i)
	}
	c.save(c.event())
	v.wantSeqs(liveBacklog + 4)
}

func TestLiveStreamEndsWithTheSession(t *testing.T) {
	c := newConsole(idleGateway(t), func(cfg *Config, _ *ext.ControlHooks) { cfg.livePing = 50 * time.Millisecond })
	url := c.serveAPI()
	v, other := c.watch(url, "viewer", "", ""), c.watch(url, "admin", "", "")
	if got := v.line(); got != ": ping" {
		t.Errorf("line = %q, want a ping", got)
	}
	c.save(c.event())
	v.wantSeqs(1)
	for range 4 {
		if got := v.line(); got != "" && got != ": ping" {
			t.Errorf("line = %q, want only pings", got) // such as the same event again
		}
	}
	if _, err := c.admin.Exec(t.Context(), "DELETE FROM users WHERE email = 'viewer@example.com'"); err != nil {
		t.Fatal(err)
	}
	v.ends()
	c.save(c.event())
	other.wantSeqs(1, 2)
}

func TestLiveStreamsAreLimited(t *testing.T) {
	c := newConsole(idleGateway(t))
	url := c.serveAPI()
	for range maxStreams - 1 {
		c.api.streams.enter(c.id)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, "GET", url+"/api/v1/stream/live", nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("X-User", "viewer")
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	c.refused("viewer", "GET", "stream/live", nil, 429, "TOO_MANY_STREAMS")
	if !c.api.streams.enter(contracts.NewTenantID()) {
		t.Error("one tenant takes the streams of another")
	}
	cancel() // the browser goes away
	c.eventually("the place is free again", func() bool {
		if !c.api.streams.enter(c.id) {
			return false
		}
		c.api.streams.leave(c.id)
		return true
	})
	for range maxStreams - 1 {
		c.api.streams.leave(c.id)
	}
	if _, ok := c.api.streams.open[c.id]; ok {
		t.Error("a tenant without streams is still counted")
	}
}

// TestStopWithOpenStreams makes sure that a browser cannot hold up a restart.
func TestStopWithOpenStreams(t *testing.T) {
	c := newConsole(idleGateway(t))
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	done := make(chan error, 1)
	go func() { done <- c.api.serve(ctx, l) }()
	v := c.watch("http://"+l.Addr().String(), "viewer", "", "")
	stop()
	v.ends()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("serve = %v", err)
		}
	case <-time.After(shutdownTime / 2):
		t.Error("the server waits for the stream")
	}
}

// TestLiveStreamMissesNothing adds events from several places at once.
func TestLiveStreamMissesNothing(t *testing.T) {
	c := newConsole(idleGateway(t))
	v := c.watch(c.serveAPI(), "viewer", "", "")
	const writers, each = 5, 40
	for range writers {
		events := make([]contracts.AuditEvent, each)
		for i := range events {
			events[i] = c.event()
		}
		go func() {
			for _, e := range events {
				if err := c.app.store.AppendAudit(c.ctx, c.app.keys.Audit.Private(), c.app.keys.Audit.ID, e); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	for i := range writers * each {
		v.wantSeqs(i + 1)
	}
}

func TestLogStream(t *testing.T) {
	c := newConsole(idleGateway(t))
	url := c.serveAPI()
	other, err := c.app.store.CreateTenant(t.Context(), "other", "Other")
	if err != nil {
		t.Fatal(err)
	}
	c.addUser("stranger", other, "admin")
	node := contracts.NewNodeID()
	add := func(tenant contracts.TenantID, messages ...string) {
		t.Helper()
		var lines []redis.TenantLog
		for _, m := range messages {
			lines = append(lines, redis.TenantLog{Tenant: tenant, Line: contracts.LogLine{
				Time: time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC), Level: "WARN", Message: m, Node: node, Attrs: map[string]string{"tool": "pay"},
			}})
		}
		if err := c.api.bus.AppendLogs(t.Context(), lines); err != nil {
			t.Fatal(err)
		}
	}
	want := func(v *liveView, messages ...string) (last string) {
		t.Helper()
		for _, m := range messages {
			id, e := v.next("log")
			c.want("a line", e, body{"time": "2026-12-28T12:00:00Z", "level": "WARN", "message": m, "node": node, "attrs": body{"tool": "pay"}})
			last = id
		}
		return last
	}
	empty := c.watchStream(url, "logs", "viewer", "", "")
	stranger := c.watchStream(url, "logs", "stranger", "", "")
	add(c.id, "one", "two")
	add(other, "theirs")
	first := want(empty, "one")
	last := want(empty, "two")
	want(stranger, "theirs")
	views := []*liveView{
		empty, c.watchStream(url, "logs", "viewer", "?after="+last, ""),
		c.watchStream(url, "logs", "viewer", "?after="+first, last), // what the browser has seen counts more
	}
	all, missed := c.watchStream(url, "logs", "viewer", "", ""), c.watchStream(url, "logs", "viewer", "", first)
	want(all, "one", "two")
	want(missed, "two")
	add(c.id, "three")
	for _, v := range append(views, all, missed) {
		want(v, "three")
	}
	var many []string
	for i := range liveBacklog + 3 {
		many = append(many, strconv.Itoa(i))
	}
	add(c.id, many...)
	want(c.watchStream(url, "logs", "viewer", "", ""), many[3:]...)

	for _, bad := range []string{"x", "-", "1", "1-", "-1", "1-1-1", "(1-1", "1-99999999999999999999", "%2B"} {
		c.refused("viewer", "GET", "stream/logs?after="+bad, nil, 422, "INVALID")
	}
	c.refused("nobody", "GET", "stream/logs", nil, 401, "UNAUTHENTICATED")
	down := newConsole(c.gateway, func(cfg *Config, _ *ext.ControlHooks) { cfg.RedisURL = "redis://127.0.0.1:1/0" })
	down.refused("viewer", "GET", "stream/logs", nil, 503, "COORD_UNAVAILABLE")
}
