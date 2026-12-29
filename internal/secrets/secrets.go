package secrets

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"

	"github.com/aws/aws-sdk-go-v2/config"

	"github.com/authreins/ztg/pkg/contracts"
	"github.com/authreins/ztg/pkg/ext"
)

// SandboxKey is the made-up key that the mock upstream accepts.
const SandboxKey = "ztg-sandbox-key"

var envPattern = regexp.MustCompile(`^ZTG_SECRET_[A-Z0-9_]+$`)

// Provider reads secrets from one kind of place. The package comment says how to add one.
type Provider interface {
	ext.SecretResolver
	// Check says what is wrong with a pointer to a secret before it is saved, or returns nil.
	// It never repeats what was entered, because people paste the key itself.
	Check(ref contracts.SecretRef) error
	// Evict forgets the logins that a tenant's secrets were read with.
	Evict(tenant contracts.TenantID)
}

// Router sends each lookup to its provider. One that is not in the map is switched off.
type Router map[contracts.SecretProvider]Provider

// Check says what is wrong with a pointer to a secret, or returns nil.
func (r Router) Check(ref contracts.SecretRef) error {
	if ref.Provider == 0 {
		return errors.New("choose where the secret is")
	}
	p := r[ref.Provider]
	if p == nil {
		return errors.New("this gateway cannot read secrets from there")
	}
	return p.Check(ref)
}

func (r Router) Resolve(ctx context.Context, tenant contracts.TenantID, ref contracts.SecretRef) ([]byte, error) {
	if tenant.IsZero() {
		return nil, errors.New("a secret lookup needs a tenant")
	}
	p := r[ref.Provider]
	if p == nil {
		return nil, fmt.Errorf("secret provider %d is not enabled", ref.Provider)
	}
	secret, err := p.Resolve(ctx, tenant, ref)
	if err != nil {
		return nil, err
	}
	if len(secret) == 0 {
		return nil, errors.New("the secret is empty")
	}
	return secret, nil
}

// NewRouter returns every provider that this gateway may use. LocalEnv is only for a gateway
// with one tenant, because its variables belong to nobody in particular.
func NewRouter(ctx context.Context, singleTenant bool) (Router, error) {
	r := Router{contracts.SecretSandbox: Sandbox{}}
	if singleTenant {
		r[contracts.SecretLocalEnv] = LocalEnv{}
	}
	// ZTG's own AWS identity, from the usual places. This makes no request yet.
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return r, fmt.Errorf("AWS Secrets Manager is switched off: %w", err)
	}
	cfg.Region = cmp.Or(cfg.Region, "us-east-1") // for STS only, a secret's ARN has its own
	r[contracts.SecretAWS] = NewAWS(cfg)
	return r, nil
}

// Evict forgets the logins that a tenant's secrets were read with. Call it when one of its
// connectors changes or is deleted, and on a kill-switch.
func (r Router) Evict(tenant contracts.TenantID) {
	for _, p := range r {
		p.Evict(tenant)
	}
}

// LocalEnv reads secrets from ZTG's own environment, for a single-tenant install. Only
// variables that start with ZTG_SECRET_ can be read, so a connector cannot reach ZTG's
// master key or database password.
type LocalEnv struct{}

func (LocalEnv) Check(ref contracts.SecretRef) error {
	if !envPattern.MatchString(ref.Name) {
		return errors.New("the secret must be the name of an environment variable that starts with ZTG_SECRET_, never the key itself")
	}
	return checkSettings(ref)
}

func (LocalEnv) Evict(contracts.TenantID) {}

func (l LocalEnv) Resolve(_ context.Context, _ contracts.TenantID, ref contracts.SecretRef) ([]byte, error) {
	if err := l.Check(ref); err != nil {
		return nil, err
	}
	v, ok := os.LookupEnv(ref.Name)
	if !ok {
		return nil, fmt.Errorf("environment variable %s is not set", ref.Name)
	}
	return []byte(v), nil
}

// Sandbox serves the mock upstream, so ZTG can be tried without any real key.
type Sandbox struct{}

func (Sandbox) Check(ref contracts.SecretRef) error {
	if ref.Name != "" {
		return errors.New("the sandbox has a key of its own, so do not enter one")
	}
	return checkSettings(ref)
}

func (Sandbox) Evict(contracts.TenantID) {}

func (s Sandbox) Resolve(_ context.Context, _ contracts.TenantID, ref contracts.SecretRef) ([]byte, error) {
	if err := s.Check(ref); err != nil {
		return nil, err
	}
	return []byte(SandboxKey), nil
}
