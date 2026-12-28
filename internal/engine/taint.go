package engine

import (
	"context"
	"time"

	"github.com/authreins/ztg/pkg/contracts"
)

type taintID struct {
	tenant contracts.TenantID
	agent  contracts.AgentID
	human  string
}

func (r *run) taintID() taintID {
	return taintID{r.call.Agent.Tenant, r.call.Agent.Agent, r.human}
}

// markTaint records that the agent is about to read content that outsiders may have
// written. It runs before the call, because an error message can hold such content too.
//
// shortcut: if Redis is down, only this runtime remembers the taint. Revisit if several
// runtimes serve one agent and Redis fails often.
func (r *run) markTaint(ctx context.Context) {
	id := r.taintID()
	if err := r.Bus.Taint(ctx, id.tenant, id.agent, id.human); err != nil {
		r.taints.Store(id, r.Now().Add(taintMemory))
		r.Log.Error("taint_untracked", r.logAttrs(err)...)
	}
}

// tainted reports whether the agent may be under the influence of an outsider. If that is
// unknown, it is.
func (r *run) tainted(ctx context.Context) bool {
	id := r.taintID()
	if tainted, err := r.Bus.Tainted(ctx, id.tenant, id.agent, id.human); err != nil || tainted {
		return true
	}
	until, ok := r.taints.Load(id)
	if !ok {
		return false
	}
	if r.Now().Before(until.(time.Time)) {
		return true
	}
	r.taints.Delete(id)
	return false
}
