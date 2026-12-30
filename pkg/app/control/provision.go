package control

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/authreins/ztg/internal/auth/login"
	"github.com/authreins/ztg/internal/httpjson"
	"github.com/authreins/ztg/internal/store/postgres"
	"github.com/authreins/ztg/internal/tenant"
	"github.com/authreins/ztg/pkg/contracts"
	"github.com/authreins/ztg/pkg/ext"
)

var (
	// ErrUserNotFound reports that no such user exists in the tenant.
	ErrUserNotFound = login.ErrNoUser
	// ErrLastAdmin reports an attempt to demote the only admin of a tenant.
	ErrLastAdmin = postgres.ErrLastAdmin
)

// User is a console user belonging to a tenant.
type User struct {
	ID    contracts.UserID `json:"id"`
	Email string           `json:"email"`
	Role  contracts.Role   `json:"role"`
}

func (a *App) mountExtensions(mux *http.ServeMux, provider ext.AuthProvider, hooks ext.ControlHooks) {
	if hooks.Routes == nil {
		return
	}
	rc := ext.RouteContext{
		Require: func(minRole contracts.Role, h http.HandlerFunc) http.Handler {
			return login.Require(provider, a.store, a.log, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				u, ok := login.UserFrom(r.Context())
				if !ok || minRole == 0 || u.Role < minRole {
					httpjson.Fail(w, forbidden)
					return
				}
				h(w, r)
			}))
		},
		Identity: func(r *http.Request) (ext.Identity, bool) {
			tid, err := tenant.FromContext(r.Context())
			if err != nil {
				return ext.Identity{}, false
			}
			u, ok := login.UserFrom(r.Context())
			if !ok {
				return ext.Identity{}, false
			}
			return ext.Identity{Tenant: tid, User: u.ID}, true
		},
	}
	hooks.Routes(mux, rc)
}

// EnsureTenant finds an active tenant by slug, or creates one with an empty policy and audit chain.
// Safe under concurrent calls for the same slug.
func (a *App) EnsureTenant(ctx context.Context, slug, name string) (contracts.TenantID, error) {
	slug = strings.ToLower(strings.TrimSpace(slug))
	name = strings.TrimSpace(name)
	if name == "" {
		name = slug
	}
	t, err := a.store.LookupTenant(ctx, slug)
	if errors.Is(err, postgres.ErrTenantNotFound) {
		if _, err := a.store.CreateTenant(ctx, slug, name); err != nil && !errors.Is(err, postgres.ErrSlugTaken) {
			return contracts.TenantID{}, err
		}
		t, err = a.store.LookupTenant(ctx, slug)
	}
	if err != nil {
		return contracts.TenantID{}, err
	}
	if t.Status != "active" {
		return contracts.TenantID{}, fmt.Errorf("the tenant %q is %s", t.Slug, t.Status)
	}
	return t.ID, nil
}

// EnsureUser finds a user by email in tenantID, or creates one with no local password.
// When initialRole is zero, the first user of a tenant becomes admin and later users become viewer.
func (a *App) EnsureUser(ctx context.Context, tenantID contracts.TenantID, email string, initialRole contracts.Role) (User, bool, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" || !strings.Contains(email, "@") {
		return User{}, false, login.ErrInvalidEmail
	}
	u, created, err := a.store.EnsureUser(tenant.NewContext(ctx, tenantID), email, initialRole)
	if err != nil {
		return User{}, false, err
	}
	return User{ID: u.ID, Email: u.Email, Role: u.Role}, created, nil
}

// ListUsers returns every console user belonging to tenantID.
func (a *App) ListUsers(ctx context.Context, tenantID contracts.TenantID) ([]User, error) {
	rows, err := a.store.ListUsers(tenant.NewContext(ctx, tenantID))
	if err != nil {
		return nil, err
	}
	out := make([]User, len(rows))
	for i, r := range rows {
		out[i] = User{ID: r.ID, Email: r.Email, Role: r.Role}
	}
	return out, nil
}

// SetUserRole changes one user's role inside tenantID. It refuses to demote the last admin.
func (a *App) SetUserRole(ctx context.Context, tenantID contracts.TenantID, userID contracts.UserID, role contracts.Role) error {
	if role == 0 {
		return errors.New("role is required")
	}
	return a.store.SetUserRole(tenant.NewContext(ctx, tenantID), userID, role)
}
