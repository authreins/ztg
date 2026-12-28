package engine

import (
	"sync"

	"github.com/authreins/ztg/pkg/contracts"
)

// Switch is the last known position of one kill-switch.
type Switch struct {
	On      bool
	Version int64
}

// Revocations keeps the kill-switches in memory, so that a runtime still knows them when
// Redis is down.
type Revocations struct {
	mu      sync.RWMutex
	tenants map[contracts.TenantID]map[string]Switch
}

func NewRevocations() *Revocations {
	return &Revocations{tenants: map[contracts.TenantID]map[string]Switch{}}
}

// Load adds a tenant's switches, by Target.Key. Until it is called, all of the tenant's
// calls are refused. Calling it again never undoes a newer change.
func (r *Revocations) Load(tenant contracts.TenantID, switches map[string]Switch) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.tenants[tenant] == nil {
		r.tenants[tenant] = map[string]Switch{}
	}
	for key, s := range switches {
		r.set(tenant, key, s)
	}
}

// Apply records one change. A change for a tenant that is not loaded is left out, because
// Load will bring it.
func (r *Revocations) Apply(tenant contracts.TenantID, k KillSwitch, version int64) error {
	key, err := k.Target.Key()
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.tenants[tenant] != nil {
		r.set(tenant, key, Switch{On: k.On, Version: version})
	}
	return nil
}

func (r *Revocations) set(tenant contracts.TenantID, key string, s Switch) {
	if s.Version > r.tenants[tenant][key].Version {
		r.tenants[tenant][key] = s
	}
}

// Check returns ErrRevoked if the tenant, the agent or the token is switched off, and
// ErrCoordUninitialized if the tenant is not loaded.
func (r *Revocations) Check(tenant contracts.TenantID, agent contracts.AgentID, token contracts.TokenID) error {
	r.mu.RLock()
	defer r.mu.RUnlock()
	switches := r.tenants[tenant]
	if switches == nil {
		return ErrCoordUninitialized
	}
	if switches[scopeTenant].On || switches[agentKey(agent)].On || switches[tokenKey(token)].On {
		return ErrRevoked
	}
	return nil
}
