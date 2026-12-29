package redis

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	goredis "github.com/redis/go-redis/v9"

	"github.com/authreins/ztg/internal/engine"
	"github.com/authreins/ztg/pkg/contracts"
)

func TestLogs(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	other := contracts.NewTenantID()
	t.Cleanup(func() { f.rdb.Del(context.Background(), logKey(other)) })
	node := contracts.NewNodeID()
	line := func(tenant contracts.TenantID, message string) TenantLog {
		return TenantLog{tenant, contracts.LogLine{
			Time: time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC), Level: "WARN", Message: message, Node: node, Attrs: map[string]string{"tool": "pay"},
		}}
	}
	add := func(lines ...TenantLog) {
		t.Helper()
		if err := f.q.AppendLogs(ctx, lines); err != nil {
			t.Fatal(err)
		}
	}
	read := func(tenant contracts.TenantID, after string, limit int64) (messages, ids []string) {
		t.Helper()
		entries, err := f.q.Logs(ctx, tenant, after, limit)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			messages, ids = append(messages, e.Message), append(ids, e.ID)
		}
		return messages, ids
	}
	if got, _ := read(f.tenant, "", 10); got != nil {
		t.Errorf("a new log = %v", got)
	}
	add(line(f.tenant, "one"), line(other, "secret"), line(f.tenant, "two"))
	add(line(f.tenant, "three"))
	got, ids := read(f.tenant, "", 10)
	if !slices.Equal(got, []string{"one", "two", "three"}) {
		t.Fatalf("lines = %v", got)
	}
	for _, c := range []struct {
		after string
		limit int64
		want  []string
	}{{ids[0], 10, []string{"two", "three"}}, {ids[2], 10, nil}, {"", 2, []string{"two", "three"}}, {ids[0], 1, []string{"three"}}} {
		if got, _ := read(f.tenant, c.after, c.limit); !slices.Equal(got, c.want) {
			t.Errorf("%d lines after %q = %v, want %v", c.limit, c.after, got, c.want)
		}
	}
	entries, err := f.q.Logs(ctx, f.tenant, "", 1)
	if err != nil || fmt.Sprint(entries[0].LogLine) != fmt.Sprint(line(f.tenant, "three").Line) {
		t.Errorf("line = %+v, %v", entries, err)
	}
	if got, _ := read(other, "", 10); !slices.Equal(got, []string{"secret"}) {
		t.Errorf("the other tenant's lines = %v", got)
	}
	if left := f.rdb.TTL(ctx, logKey(f.tenant)).Val(); left <= logKeep-time.Minute || left > logKeep {
		t.Errorf("the log is kept for %s", left)
	}

	// An entry that cannot be read does not stop the others, or come again and again.
	f.rdb.XAdd(ctx, &goredis.XAddArgs{Stream: logKey(f.tenant), Values: []string{"line", "{"}})
	f.rdb.XAdd(ctx, &goredis.XAddArgs{Stream: logKey(f.tenant), Values: []string{"line", `{"message":"four","new":1}`}})
	if got, _ := read(f.tenant, ids[2], 10); !slices.Equal(got, []string{"this log line cannot be read", "four"}) {
		t.Errorf("with a bad entry = %v", got)
	}

	var many []TenantLog
	for range 2 * maxLogLines {
		many = append(many, line(f.tenant, "x"))
	}
	add(many...)
	if n := f.rdb.XLen(ctx, logKey(f.tenant)).Val(); n < maxLogLines || n > maxLogLines+200 {
		t.Errorf("the log has %d lines", n)
	}

	if err := f.q.AppendLogs(ctx, []TenantLog{line(contracts.TenantID{}, "x")}); err == nil {
		t.Error("a line without a tenant was accepted")
	}
	if _, err := f.q.Logs(ctx, contracts.TenantID{}, "", 1); err == nil {
		t.Error("a log without a tenant was read")
	}
	// Trying again would not help, and repeat the lines of the others.
	f.rdb.Set(ctx, logKey(other), "x", time.Minute)
	if err := f.q.AppendLogs(ctx, []TenantLog{line(other, "x")}); err == nil || errors.Is(err, engine.ErrCoordUnavailable) {
		t.Errorf("refused by Redis = %v", err)
	}
}

func TestLogsWithoutRedis(t *testing.T) {
	b, err := Open("redis://127.0.0.1:1/0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = b.Close() }()
	if err := b.AppendLogs(t.Context(), []TenantLog{{contracts.NewTenantID(), contracts.LogLine{Node: contracts.NewNodeID()}}}); !errors.Is(err, engine.ErrCoordUnavailable) {
		t.Errorf("AppendLogs = %v, want ErrCoordUnavailable", err)
	}
	if _, err := b.Logs(t.Context(), contracts.NewTenantID(), "", 1); !errors.Is(err, engine.ErrCoordUnavailable) {
		t.Errorf("Logs = %v, want ErrCoordUnavailable", err)
	}
}
