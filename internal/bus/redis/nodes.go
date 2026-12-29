package redis

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	goredis "github.com/redis/go-redis/v9"

	"github.com/authreins/ztg/pkg/contracts"
)

const (
	nodesKey = "ztg:runtime:nodes"
	// nodeKeep is how long a runtime that has stopped without a goodbye is still shown.
	nodeKeep = time.Hour
)

// Node is a runtime, and how long ago it was heard of.
type Node struct {
	contracts.RuntimeNode
	Age time.Duration
}

// Beat says that a runtime is alive.
func (b *Bus) Beat(ctx context.Context, n contracts.RuntimeNode) error {
	data, err := json.Marshal(n)
	if err != nil {
		return fmt.Errorf("encode the runtime node: %w", err)
	}
	options := &goredis.HSetEXOptions{ExpirationType: goredis.HSetEXExpirationPX, ExpirationVal: nodeKeep.Milliseconds()}
	if err := b.rdb.HSetEXWithArgs(ctx, nodesKey, options, n.ID.String(), string(data)).Err(); err != nil {
		return unavailable(err)
	}
	return nil
}

// Leave removes a runtime that stops on purpose.
func (b *Bus) Leave(ctx context.Context, id contracts.NodeID) error {
	if err := b.rdb.HDel(ctx, nodesKey, id.String()).Err(); err != nil {
		return unavailable(err)
	}
	return nil
}

// Nodes returns the runtimes of the last hour, the newest first. Their age comes from the clock
// of Redis alone, so the clocks of the servers do not matter. An entry that cannot be read is
// left out and reported in the error, next to the good ones.
//
// shortcut: this reads what the nodes say about all tenants, revisit with thousands of them.
func (b *Bus) Nodes(ctx context.Context) ([]Node, error) {
	all, err := b.rdb.HGetAll(ctx, nodesKey).Result()
	if err != nil {
		return nil, unavailable(err)
	}
	var ids []string
	for id := range all {
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return nil, nil
	}
	left, err := b.rdb.HPTTL(ctx, nodesKey, ids...).Result()
	if err != nil {
		return nil, unavailable(err)
	}
	if len(left) != len(ids) {
		return nil, unavailable(errors.New("no answer for some of the runtime nodes"))
	}
	var nodes []Node
	var refused error
	for i, id := range ids {
		if left[i] < 0 {
			continue // it has just left
		}
		n := Node{Age: max(0, nodeKeep-time.Duration(left[i])*time.Millisecond)}
		// Newer runtimes may say more than this knows.
		if err := json.Unmarshal([]byte(all[id]), &n.RuntimeNode); err != nil || n.ID.String() != id {
			refused = errors.Join(refused, fmt.Errorf("the entry of runtime node %.40q is not valid", id))
			continue
		}
		nodes = append(nodes, n)
	}
	slices.SortFunc(nodes, func(a, b Node) int {
		return cmp.Or(b.StartedAt.Compare(a.StartedAt), cmp.Compare(a.ID.String(), b.ID.String()))
	})
	return nodes, refused
}
