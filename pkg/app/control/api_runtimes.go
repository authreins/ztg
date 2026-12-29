package control

import (
	"errors"
	"time"

	"github.com/authreins/ztg/internal/engine"
	"github.com/authreins/ztg/pkg/contracts"
)

// nodeLost is after three beats that did not come.
const nodeLost = 35 * time.Second

// listRuntimes shows every runtime, but only what it does for the user's own tenant.
func (a *App) listRuntimes(r *request) (any, error) {
	ctx, cancel := r.status()
	defer cancel()
	nodes, err := a.bus.Nodes(ctx)
	if errors.Is(err, engine.ErrCoordUnavailable) {
		return nil, err
	}
	if err != nil {
		a.log.WarnContext(ctx, "runtime_node_refused", "error", err)
	}
	type view struct {
		ID contracts.NodeID `json:"id"`
		// Host is left out of a gateway with several tenants, whose servers are none of
		// their business.
		Host string `json:"host,omitempty"`
		// Log is the runtime's own, and left out for the same reason.
		Log       []contracts.LogLine `json:"log,omitempty"`
		Version   string              `json:"version"`
		StartedAt time.Time           `json:"started_at"`
		// Online is false if the runtime has not been heard of lately.
		Online      bool  `json:"online"`
		LastSeenAgo int64 `json:"last_seen_seconds_ago"`
		// A runtime loads a tenant with its first call, so all of this is 0 before.
		contracts.TenantLoad
	}
	views := []view{}
	for _, n := range nodes {
		v := view{n.ID, "", nil, n.Version, n.StartedAt, n.Age < nodeLost, int64(n.Age.Seconds()), n.Tenants[r.tenant]}
		if a.singleTenant {
			v.Host, v.Log = n.Host, n.Log
		}
		views = append(views, v)
	}
	return map[string]any{"runtimes": views}, nil
}
