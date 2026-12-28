package secrets

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"

	"github.com/authreins/ztg/pkg/contracts"
	"github.com/authreins/ztg/pkg/ext"
)

// SandboxKey is the made-up key that the mock upstream accepts.
const SandboxKey = "ztg-sandbox-key"

var envPattern = regexp.MustCompile(`^ZTG_SECRET_[A-Z0-9_]+$`)

// Router sends each lookup to its provider's resolver. A provider that is not in the map
// is switched off.
type Router map[contracts.SecretProvider]ext.SecretResolver

func (r Router) Resolve(ctx context.Context, tenant contracts.TenantID, ref contracts.SecretRef) ([]byte, error) {
	if tenant.IsZero() {
		return nil, errors.New("a secret lookup needs a tenant")
	}
	resolver := r[ref.Provider]
	if resolver == nil {
		return nil, fmt.Errorf("secret provider %d is not enabled", ref.Provider)
	}
	secret, err := resolver.Resolve(ctx, tenant, ref)
	if err != nil {
		return nil, err
	}
	if len(secret) == 0 {
		return nil, errors.New("the secret is empty")
	}
	return secret, nil
}

// LocalEnv reads secrets from ZTG's own environment, for a single-tenant install. Only
// variables that start with ZTG_SECRET_ can be read, so a connector cannot reach ZTG's
// master key or database password.
type LocalEnv struct{}

func (LocalEnv) Resolve(_ context.Context, _ contracts.TenantID, ref contracts.SecretRef) ([]byte, error) {
	// The name is left out of the message in case someone pasted a key there.
	if !envPattern.MatchString(ref.Name) {
		return nil, errors.New("the variable name must start with ZTG_SECRET_ and use only capitals, digits and underscores")
	}
	v, ok := os.LookupEnv(ref.Name)
	if !ok {
		return nil, fmt.Errorf("environment variable %s is not set", ref.Name)
	}
	return []byte(v), nil
}

// Sandbox serves the mock upstream, so ZTG can be tried without any real key.
type Sandbox struct{}

func (Sandbox) Resolve(context.Context, contracts.TenantID, contracts.SecretRef) ([]byte, error) {
	return []byte(SandboxKey), nil
}
