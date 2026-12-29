package runtime

import (
	"context"
	"os"
	"runtime/debug"
	"time"

	"github.com/authreins/ztg/pkg/contracts"
)

const (
	beatPause = 10 * time.Second
	// beatTime is how long Redis may take to accept a beat.
	beatTime = 2 * time.Second
)

// beat tells ztg-control through Redis that this runtime is alive, until ctx ends.
func (a *App) beat(ctx context.Context, every time.Duration) {
	log := a.state.quietLog("stream", "heartbeat")
	host, err := os.Hostname()
	if err != nil {
		log(ctx, err)
	}
	n := contracts.RuntimeNode{ID: a.logs.node, Host: host, Version: version(), StartedAt: time.Now().UTC()}
	for ctx.Err() == nil {
		n.Log = a.logs.latest()
		n.Tenants = map[contracts.TenantID]contracts.TenantLoad{}
		for id, t := range a.state.known() {
			n.Tenants[id] = contracts.TenantLoad{
				PolicyVersion: t.Version(), Calls: a.gateway.Calls(id), Waiting: a.gateway.Engine.Waiting(id), DroppedAudits: a.gateway.Engine.DroppedAudits(id),
			}
		}
		one, cancel := context.WithTimeout(ctx, beatTime)
		err := a.bus.Beat(one, n)
		cancel()
		if err != nil && ctx.Err() == nil {
			log(ctx, err)
		}
		pause(ctx, every)
	}
	last, cancel := context.WithTimeout(context.WithoutCancel(ctx), beatTime)
	defer cancel()
	_ = a.bus.Leave(last, n.ID) // otherwise it shows as lost for an hour
}

// version is the module's version, which Go takes from the Git tag or commit.
func version() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	return info.Main.Version
}
