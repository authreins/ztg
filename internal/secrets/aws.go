package secrets

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/authreins/ztg/pkg/contracts"
)

var regionPattern = regexp.MustCompile(`^[a-z0-9-]+$`)

// AWS reads secrets from the customer's own Secrets Manager. It takes on a role in the
// customer's account, which must require the tenant's external ID.
//
// Only the role's temporary login is kept in memory, for up to 15 minutes. The secret is
// fetched on every call.
type AWS struct {
	cfg aws.Config
	sts *sts.Client

	mu     sync.Mutex
	logins map[login]*aws.CredentialsCache
}

type login struct {
	tenant              contracts.TenantID
	roleARN, externalID string
}

// NewAWS uses cfg as ZTG's own AWS identity.
func NewAWS(cfg aws.Config) *AWS {
	return &AWS{cfg: cfg, sts: sts.NewFromConfig(cfg), logins: map[login]*aws.CredentialsCache{}}
}

func (a *AWS) Resolve(ctx context.Context, tenant contracts.TenantID, ref contracts.SecretRef) ([]byte, error) {
	// Values that fail these checks stay out of the messages, in case someone pasted a
	// key there.
	secret, err := arn.Parse(ref.Name)
	if err != nil || secret.Service != "secretsmanager" || !regionPattern.MatchString(secret.Region) {
		return nil, errors.New("the secret must be a Secrets Manager ARN")
	}
	if role, err := arn.Parse(ref.RoleARN); err != nil || role.Service != "iam" {
		return nil, errors.New("the role must be an IAM role ARN")
	}
	if ref.ExternalID == "" {
		// Without it, any ZTG tenant could name this role and read the secret.
		return nil, errors.New("an external ID is required")
	}
	client := secretsmanager.NewFromConfig(a.cfg, func(o *secretsmanager.Options) {
		o.Region = secret.Region
		o.Credentials = a.login(login{tenant, ref.RoleARN, ref.ExternalID})
	})
	out, err := client.GetSecretValue(ctx, &secretsmanager.GetSecretValueInput{SecretId: &ref.Name})
	if err != nil {
		return nil, fmt.Errorf("read secret from AWS: %w", err)
	}
	if out.SecretString != nil {
		// The SDK returns a string, which Go cannot wipe. Only this copy can be cleared.
		return []byte(*out.SecretString), nil
	}
	return out.SecretBinary, nil
}

func (a *AWS) login(key login) *aws.CredentialsCache {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.logins[key] == nil {
		// The cache renews a login shortly before it expires.
		a.logins[key] = aws.NewCredentialsCache(stscreds.NewAssumeRoleProvider(a.sts, key.roleARN, func(o *stscreds.AssumeRoleOptions) {
			o.ExternalID = &key.externalID
			o.Duration = 15 * time.Minute
			// Shows up in the customer's CloudTrail.
			o.RoleSessionName = "ztg-" + key.tenant.String()
		}))
	}
	return a.logins[key]
}

// Evict forgets a tenant's AWS logins. Call it when one of its connectors changes or is
// deleted, and on a kill-switch.
func (a *AWS) Evict(tenant contracts.TenantID) {
	a.mu.Lock()
	defer a.mu.Unlock()
	maps.DeleteFunc(a.logins, func(key login, _ *aws.CredentialsCache) bool { return key.tenant == tenant })
}
