package contracts

import "time"

// RuntimeNode is what a running ztg-runtime says about itself every few seconds.
type RuntimeNode struct {
	// ID is new on every start.
	ID        NodeID    `json:"id"`
	Host      string    `json:"host"`
	Version   string    `json:"version"`
	StartedAt time.Time `json:"started_at"`
	// Tenants are those that some agent has called for since the start. A tenant must never
	// see what this says about another one.
	Tenants map[TenantID]TenantLoad `json:"tenants"`
}

// TenantLoad is what one runtime does for one tenant.
type TenantLoad struct {
	// PolicyVersion is the version in use, or 0 if there is none.
	PolicyVersion int64 `json:"policy_version"`
	// Calls are in progress, and Waiting is how many of them wait for a person.
	Calls   int `json:"calls"`
	Waiting int `json:"waiting"`
	// DroppedAudits counts the events since the start that are missing in the audit log.
	DroppedAudits int64 `json:"dropped_audits"`
}
