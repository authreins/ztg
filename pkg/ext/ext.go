package ext

import (
	"context"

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

// Entitlements reports which features a tenant may use.
type Entitlements interface {
	Enabled(ctx context.Context, tenant contracts.TenantID, f Feature) bool
}

// AuditSink receives a copy of audit events. The Postgres audit log is always
// written, whatever the sink does.
type AuditSink interface {
	Export(ctx context.Context, events []contracts.AuditEvent) error
}

// SecretResolver fetches a connector's secret at call time. It must never cache, store or
// log the secret. The caller clears the returned bytes after use.
type SecretResolver interface {
	Resolve(ctx context.Context, tenant contracts.TenantID, ref contracts.SecretRef) ([]byte, error)
}

// NoopEntitlements grants nothing.
type NoopEntitlements struct{}

func (NoopEntitlements) Enabled(context.Context, contracts.TenantID, Feature) bool { return false }

// NoopAuditSink exports nothing.
type NoopAuditSink struct{}

func (NoopAuditSink) Export(context.Context, []contracts.AuditEvent) error { return nil }

// ControlHooks extends the management plane.
type ControlHooks struct {
	// SingleTenant turns off the shared-deployment safeguards. It is opt-in, so
	// hooks that forget to set it stay protected.
	SingleTenant bool
	Entitlements Entitlements
	AuditSink    AuditSink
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
		Control: ControlHooks{SingleTenant: true, Entitlements: NoopEntitlements{}, AuditSink: NoopAuditSink{}},
		Runtime: RuntimeHooks{SingleTenant: true},
	}
}
