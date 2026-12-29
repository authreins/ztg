package secrets

import (
	"errors"
	"regexp"

	"github.com/authreins/ztg/pkg/contracts"
)

// The same patterns as in the connectors table.
var (
	secretARNPattern = regexp.MustCompile(`^arn:aws[a-z-]*:secretsmanager:[a-z0-9-]+:[0-9]{12}:secret:[A-Za-z0-9/_+=.@!-]+$`)
	roleARNPattern   = regexp.MustCompile(`^arn:aws[a-z-]*:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]+$`)
)

// CheckRef says what is wrong with a pointer to a secret, or returns nil. It never repeats
// what was entered, because people paste the key itself.
func CheckRef(ref contracts.SecretRef) error {
	switch ref.Provider {
	case contracts.SecretAWS:
		if !secretARNPattern.MatchString(ref.Name) {
			return errors.New("the secret must be the ARN of a secret in AWS Secrets Manager, never the key itself")
		}
		if !roleARNPattern.MatchString(ref.RoleARN) {
			return errors.New("the role must be the ARN of an IAM role that may read the secret")
		}
		return nil
	case contracts.SecretLocalEnv:
		if !envPattern.MatchString(ref.Name) {
			return errors.New("the secret must be the name of an environment variable that starts with ZTG_SECRET_, never the key itself")
		}
	case contracts.SecretSandbox:
		if ref.Name != "" {
			return errors.New("the sandbox has a key of its own, so do not enter one")
		}
	default:
		return errors.New("choose where the secret is: aws_secrets_manager, local_env or mock_sandbox")
	}
	if ref.RoleARN != "" {
		return errors.New("only AWS secrets have a role")
	}
	return nil
}
