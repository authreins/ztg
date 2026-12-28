package tenant

import (
	"context"
	"errors"

	"github.com/authreins/ztg/pkg/contracts"
)

// ErrNoTenant means the context carries no usable tenant, so the caller must stop.
var ErrNoTenant = errors.New("no tenant in context")

type contextKey struct{}

// NewContext returns a context that carries the tenant.
func NewContext(ctx context.Context, id contracts.TenantID) context.Context {
	return context.WithValue(ctx, contextKey{}, id)
}

// FromContext returns the tenant, or ErrNoTenant if it is missing or zero.
func FromContext(ctx context.Context) (contracts.TenantID, error) {
	id, _ := ctx.Value(contextKey{}).(contracts.TenantID)
	if id.IsZero() {
		return contracts.TenantID{}, ErrNoTenant
	}
	return id, nil
}
