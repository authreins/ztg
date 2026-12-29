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
	ec2imds "github.com/aws/aws-sdk-go-v2/feature/ec2/imds"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"

	"github.com/authreins/ztg/pkg/contracts"
)

// roleSetting names the role in the customer's account that may read the secret.
const roleSetting = "role_arn"

// The same patterns as in the connectors table.
var (
	secretARNPattern = regexp.MustCompile(`^arn:aws[a-z-]*:secretsmanager:[a-z0-9-]+:[0-9]{12}:secret:[A-Za-z0-9/_+=.@!-]+$`)
	roleARNPattern   = regexp.MustCompile(`^arn:aws[a-z-]*:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]+$`)
)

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

func (*AWS) Check(ref contracts.SecretRef) error {
	if !secretARNPattern.MatchString(ref.Name) {
		return errors.New("the secret must be the ARN of a secret in AWS Secrets Manager, never the key itself")
	}
	if !roleARNPattern.MatchString(ref.Settings[roleSetting]) {
		return errors.New("the role must be the ARN of an IAM role that may read the secret")
	}
	return checkSettings(ref, roleSetting)
}

func (a *AWS) Resolve(ctx context.Context, tenant contracts.TenantID, ref contracts.SecretRef) ([]byte, error) {
	if err := a.Check(ref); err != nil {
		return nil, err
	}
	if ref.ExternalID == "" {
		// Without it, any ZTG tenant could name this role and read the secret.
		return nil, errors.New("an external ID is required")
	}
	secret, err := arn.Parse(ref.Name)
	if err != nil {
		return nil, errors.New("the secret must be a Secrets Manager ARN")
	}
	client := secretsmanager.NewFromConfig(a.cfg, func(o *secretsmanager.Options) {
		o.Region = secret.Region
		o.Credentials = a.login(login{tenant, ref.Settings[roleSetting], ref.ExternalID})
	})
	out, err := client.GetSecretValue(ctx, &secretsmanager.GetSecretValueInput{SecretId: &ref.Name})
	if err != nil {
		return nil, explain(err)
	}
	if out.SecretString != nil {
		// The SDK returns a string, which Go cannot wipe. Only this copy can be cleared.
		return []byte(*out.SecretString), nil
	}
	return out.SecretBinary, nil
}

// explain says what to do about the errors that people meet while they set AWS up.
func explain(err error) error {
	assuming := false
	for op, ok := errors.AsType[*smithy.OperationError](err); ok; op, ok = errors.AsType[*smithy.OperationError](op.Err) {
		switch {
		case op.Service() == ec2imds.ServiceID:
			// Without any other login, the SDK asks the server that it runs on for one.
			return errors.New("ZTG has no AWS login of its own, which it needs to take on the role")
		case op.Operation() == "AssumeRole":
			assuming = true
		}
	}
	api, ok := errors.AsType[smithy.APIError](err)
	if !ok {
		return fmt.Errorf("read secret from AWS: %w", err)
	}
	var what string
	switch code := api.ErrorCode(); {
	case code == "InvalidClientTokenId" || code == "SignatureDoesNotMatch" || code == "ExpiredToken":
		what = "AWS does not accept ZTG's own login"
	case assuming:
		what = "ZTG may not take on the role: its trust policy must name ZTG's user or role and the external ID, and ZTG needs the permission sts:AssumeRole for it"
	case code == "AccessDeniedException":
		what = "the role may not read the secret: it needs the permission secretsmanager:GetSecretValue, and kms:Decrypt if the secret has a KMS key of its own"
	case code == "ResourceNotFoundException":
		what = "there is no such secret, or it has no value"
	default:
		what = "read secret from AWS"
	}
	return fmt.Errorf("%s (%s: %s)", what, api.ErrorCode(), api.ErrorMessage())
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
