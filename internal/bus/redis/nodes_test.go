package redis

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/authreins/ztg/internal/engine"
	"github.com/authreins/ztg/pkg/contracts"
)

func TestNodes(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	f.rdb.Del(ctx, nodesKey)
	t.Cleanup(func() { f.rdb.Del(context.Background(), nodesKey) })
	ids := func() (got []contracts.NodeID) {
		t.Helper()
		nodes, err := f.q.Nodes(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range nodes {
			got = append(got, n.ID)
		}
		return got
	}
	if got := ids(); got != nil {
		t.Errorf("nodes before the first beat = %v", got)
	}

	started := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC) // a server's clock may be wrong
	load := contracts.TenantLoad{PolicyVersion: 3, Calls: 2, Waiting: 1, DroppedAudits: 4}
	one := contracts.RuntimeNode{ID: contracts.NewNodeID(), Host: "a", Version: "v1", StartedAt: started, Tenants: map[contracts.TenantID]contracts.TenantLoad{f.tenant: load}}
	two := contracts.RuntimeNode{ID: contracts.NewNodeID(), Host: "b", StartedAt: started.Add(time.Hour)}
	for _, n := range []contracts.RuntimeNode{one, two, one} {
		if err := f.q.Beat(ctx, n); err != nil {
			t.Fatal(err)
		}
	}
	if got := ids(); !slices.Equal(got, []contracts.NodeID{two.ID, one.ID}) {
		t.Errorf("nodes = %v, want the newest first", got)
	}
	// It was last heard of 40 minutes ago.
	if err := f.rdb.HPExpire(ctx, nodesKey, 20*time.Minute, one.ID.String()).Err(); err != nil {
		t.Fatal(err)
	}
	nodes, err := f.q.Nodes(ctx)
	if err != nil || len(nodes) != 2 {
		t.Fatalf("Nodes = %+v, %v", nodes, err)
	}
	if n := nodes[1]; n.Host != "a" || n.Version != "v1" || !n.StartedAt.Equal(started) || n.Tenants[f.tenant] != load {
		t.Errorf("node = %+v", n)
	}
	if age := nodes[1].Age; age < 40*time.Minute || age > 41*time.Minute {
		t.Errorf("age of the silent node = %s", age)
	}
	if age := nodes[0].Age; age < 0 || age > 5*time.Second {
		t.Errorf("age of the other node = %s", age)
	}
	if err := f.q.Beat(ctx, one); err != nil {
		t.Fatal(err)
	}
	if left := f.rdb.HPTTL(ctx, nodesKey, one.ID.String()).Val(); len(left) != 1 || left[0] > nodeKeep.Milliseconds() {
		t.Errorf("a node is kept for %v ms", left)
	}
	if nodes, err := f.q.Nodes(ctx); err != nil || nodes[1].Age > 5*time.Second {
		t.Errorf("after another beat = %+v, %v", nodes, err)
	}

	// A bad entry does not hide the good ones, and a newer runtime may say more.
	other := contracts.NewNodeID()
	for field, value := range map[string]string{"x": "{", contracts.NewNodeID().String(): `{"id":"` + one.ID.String() + `"}`, other.String(): `{"id":"` + other.String() + `","new":1}`} {
		if err := f.rdb.HSet(ctx, nodesKey, field, value).Err(); err != nil {
			t.Fatal(err)
		}
		f.rdb.HPExpire(ctx, nodesKey, time.Hour, field)
	}
	// Nobody knows how old an entry is that never ends.
	forever := contracts.NewNodeID().String()
	if err := f.rdb.HSet(ctx, nodesKey, forever, `{"id":"`+forever+`"}`).Err(); err != nil {
		t.Fatal(err)
	}
	nodes, err = f.q.Nodes(ctx)
	if err == nil || errors.Is(err, engine.ErrCoordUnavailable) || len(nodes) != 3 {
		t.Errorf("with bad entries = %+v, %v", nodes, err)
	}
	f.rdb.Del(ctx, nodesKey)

	for _, n := range []contracts.RuntimeNode{one, two} {
		if err := f.q.Beat(ctx, n); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.q.Leave(ctx, one.ID); err != nil {
		t.Fatal(err)
	}
	if got := ids(); !slices.Equal(got, []contracts.NodeID{two.ID}) {
		t.Errorf("after one has left = %v", got)
	}
	// A runtime that never says goodbye is forgotten in the end.
	f.rdb.HPExpire(ctx, nodesKey, time.Millisecond, two.ID.String())
	time.Sleep(20 * time.Millisecond)
	if got := ids(); got != nil {
		t.Errorf("after an hour = %v", got)
	}
	if err := f.q.Beat(ctx, contracts.RuntimeNode{}); err == nil {
		t.Error("a node without an ID was accepted")
	}
}

func TestNodesWithoutRedis(t *testing.T) {
	b, err := Open("redis://127.0.0.1:1/0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = b.Close() }()
	_, err = b.Nodes(t.Context())
	for name, err := range map[string]error{"Nodes": err, "Beat": b.Beat(t.Context(), contracts.RuntimeNode{ID: contracts.NewNodeID()}), "Leave": b.Leave(t.Context(), contracts.NewNodeID())} {
		if !errors.Is(err, engine.ErrCoordUnavailable) {
			t.Errorf("%s = %v, want ErrCoordUnavailable", name, err)
		}
	}
}
