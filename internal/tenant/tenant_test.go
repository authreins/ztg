package tenant

import (
	"context"
	"errors"
	"testing"

	"github.com/authreins/ztg/pkg/contracts"
)

func TestFromContext(t *testing.T) {
	id := contracts.NewTenantID()
	tests := []struct {
		name    string
		ctx     context.Context
		want    contracts.TenantID
		wantErr error
	}{
		{"present", NewContext(t.Context(), id), id, nil},
		{"missing", t.Context(), contracts.TenantID{}, ErrNoTenant},
		{"zero", NewContext(t.Context(), contracts.TenantID{}), contracts.TenantID{}, ErrNoTenant},
		{"zero hides an outer tenant", NewContext(NewContext(t.Context(), id), contracts.TenantID{}), contracts.TenantID{}, ErrNoTenant},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := FromContext(tt.ctx)
			if got != tt.want || !errors.Is(err, tt.wantErr) {
				t.Errorf("FromContext() = %v, %v; want %v, %v", got, err, tt.want, tt.wantErr)
			}
		})
	}
}
