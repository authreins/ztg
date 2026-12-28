package ext

import (
	"testing"

	"github.com/authreins/ztg/pkg/contracts"
)

func TestDefaultsGrantNoEntitlements(t *testing.T) {
	ent := Defaults().Control.Entitlements
	for _, f := range []Feature{FeatureSSOSAML, FeatureSCIM, FeatureCustomRBAC, FeatureSIEMExport, FeatureMultiApprover, FeatureCompliancePDF, "unknown"} {
		if ent.Enabled(t.Context(), contracts.NewTenantID(), f) {
			t.Errorf("default entitlements enable %q", f)
		}
	}
}

func TestDefaultAuditSinkAcceptsEvents(t *testing.T) {
	if err := Defaults().Control.AuditSink.Export(t.Context(), []contracts.AuditEvent{{}}); err != nil {
		t.Errorf("Export() = %v", err)
	}
}

// Forgetting to configure the hooks must leave the shared-deployment safeguards on.
func TestSingleTenantIsOptIn(t *testing.T) {
	if (ControlHooks{}).SingleTenant || (RuntimeHooks{}).SingleTenant {
		t.Error("zero-value hooks claim to be single-tenant")
	}
	if d := Defaults(); !d.Control.SingleTenant || !d.Runtime.SingleTenant {
		t.Error("OSS defaults must be single-tenant")
	}
}
