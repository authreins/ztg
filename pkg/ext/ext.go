package ext

import (
	"context"
	"errors"
	"net/http"

	"github.com/authreins/ztg/pkg/contracts"
)

// Feature is an optional capability that the open-source edition leaves off.
type Feature string

const (
	FeatureSSOSAML       Feature = "sso_saml"
	FeatureSCIM          Feature = "scim"
	FeatureCustomRBAC    Feature = "custom_rbac"
	FeatureSIEMExport    Feature = "siem_export"
	FeatureMultiApprover Feature = "multi_approver"
	FeatureCompliancePDF Feature = "compliance_pdf"
)

// Features returns every feature.
func Features() []Feature {
	return []Feature{FeatureSSOSAML, FeatureSCIM, FeatureCustomRBAC, FeatureSIEMExport, FeatureMultiApprover, FeatureCompliancePDF}
}

// Entitlements reports which features a tenant may use.
type Entitlements interface {
	Enabled(ctx context.Context, tenant contracts.TenantID, f Feature) bool
}

// AuditSink receives a copy of audit events. The Postgres audit log is always
// written, whatever the sink does.
//
// Export should return quickly, because events are exported before the next ones are saved.
// Events of several tenants can come together, an event can come twice, and events whose
// export fails are not sent again.
type AuditSink interface {
	Export(ctx context.Context, events []contracts.AuditEvent) error
}

// SecretResolver fetches a connector's secret at call time. It must never cache, store or
// log the secret. The caller clears the returned bytes after use.
type SecretResolver interface {
	Resolve(ctx context.Context, tenant contracts.TenantID, ref contracts.SecretRef) ([]byte, error)
}

// ErrUnauthenticated means the request carries no valid sign-in.
var ErrUnauthenticated = errors.New("not signed in")

// Identity is who signed in, by ZTG's own IDs. It says nothing about what they may do:
// ZTG stores the role itself and reads it for every request.
type Identity struct {
	Tenant contracts.TenantID
	User   contracts.UserID
}

// AuthProvider tells who sent a console request. It verifies the sign-in on every call and
// returns ErrUnauthenticated if there is none.
type AuthProvider interface {
	Authenticate(r *http.Request) (Identity, error)
}

// NoopEntitlements grants nothing.
type NoopEntitlements struct{}

func (NoopEntitlements) Enabled(context.Context, contracts.TenantID, Feature) bool { return false }

// NoopAuditSink exports nothing.
type NoopAuditSink struct{}

func (NoopAuditSink) Export(context.Context, []contracts.AuditEvent) error { return nil }

// RouteContext exposes core authentication and role checks to extension HTTP routes so they
// run behind the same AuthProvider and cross-origin protection as the built-in API.
type RouteContext struct {
	// Require wraps h so only authenticated users with at least minRole may call it.
	Require func(minRole contracts.Role, h http.HandlerFunc) http.Handler
	// Identity returns the verified Identity stored on r.Context() by Require.
	Identity func(r *http.Request) (Identity, bool)
}

// RouteRegistrar mounts additional HTTP routes on the control plane's ServeMux.
type RouteRegistrar func(mux *http.ServeMux, rc RouteContext)

// ControlHooks extends the management plane.
type ControlHooks struct {
	// SingleTenant turns off the shared-deployment safeguards. It is opt-in, so
	// hooks that forget to set it stay protected.
	SingleTenant bool
	// Edition is the name that the API shows, such as "oss".
	Edition string
	// Auth is nil for the built-in local login, which works only with SingleTenant.
	Auth         AuthProvider
	Entitlements Entitlements
	AuditSink    AuditSink
	// Routes optionally mounts additional HTTP routes on the control plane.
	Routes RouteRegistrar
}

// RuntimeHooks extends the runtime plane.
type RuntimeHooks struct {
	// SingleTenant has the same meaning as in ControlHooks.
	SingleTenant bool
}

// Hooks holds the extensions for both planes.
type Hooks struct {
	Control ControlHooks
	Runtime RuntimeHooks
}

// Defaults returns the open-source edition: one tenant and no optional features.
func Defaults() Hooks {
	return Hooks{
		Control: ControlHooks{SingleTenant: true, Edition: "oss", Entitlements: NoopEntitlements{}, AuditSink: NoopAuditSink{}},
		Runtime: RuntimeHooks{SingleTenant: true},
	}
}
