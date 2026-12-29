package secrets

import (
	"strings"
	"testing"

	"github.com/authreins/ztg/pkg/contracts"
)

func TestCheckRef(t *testing.T) {
	aws := func(name, role string) contracts.SecretRef {
		return contracts.SecretRef{Provider: contracts.SecretAWS, Name: name, RoleARN: role}
	}
	env := func(name string) contracts.SecretRef {
		return contracts.SecretRef{Provider: contracts.SecretLocalEnv, Name: name}
	}
	for name, ref := range map[string]contracts.SecretRef{
		"AWS": aws(secretARN, roleARN), "AWS in China": aws("arn:aws-cn:secretsmanager:cn-north-1:123456789012:secret:a/b-AbCdEf", "arn:aws-cn:iam::123456789012:role/path/ztg"),
		"env": env("ZTG_SECRET_STRIPE_2"), "sandbox": {Provider: contracts.SecretSandbox},
	} {
		if err := CheckRef(ref); err != nil {
			t.Errorf("%s = %v", name, err)
		}
	}
	for name, ref := range map[string]contracts.SecretRef{
		"nothing": {}, "AWS with a key": aws(canary, roleARN), "AWS with a key after the ARN": aws(secretARN+" "+canary, roleARN), "AWS with a key as the role": aws(secretARN, canary),
		"AWS without a role": aws(secretARN, ""), "AWS with a user": aws(secretARN, "arn:aws:iam::123456789012:user/ann"), "AWS with a role as the secret": aws(roleARN, roleARN), "two lines": aws(secretARN+"\n", roleARN),
		"env with a key": env(canary), "env of ZTG": env("ZTG_MASTER_KEY"), "env without a name": env("ZTG_SECRET_"), "env, two lines": env("ZTG_SECRET_A\n"),
		"env with a role": {Provider: contracts.SecretLocalEnv, Name: "ZTG_SECRET_A", RoleARN: roleARN}, "sandbox with a key": {Provider: contracts.SecretSandbox, Name: canary},
		"sandbox with a role": {Provider: contracts.SecretSandbox, RoleARN: roleARN},
	} {
		if err := CheckRef(ref); err == nil || strings.Contains(err.Error(), "canary") {
			t.Errorf("%s = %v", name, err)
		}
	}
}

func TestNewRouter(t *testing.T) {
	t.Setenv("AWS_CONFIG_FILE", t.TempDir()+"/none")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", t.TempDir()+"/none")
	for _, name := range []string{"AWS_PROFILE", "AWS_REGION", "AWS_DEFAULT_REGION"} {
		t.Setenv(name, "")
	}
	for _, single := range []bool{true, false} {
		r, err := NewRouter(t.Context(), single)
		if err != nil {
			t.Fatal(err)
		}
		if r[contracts.SecretSandbox] == nil || r[contracts.SecretAWS] == nil || (r[contracts.SecretLocalEnv] != nil) != single {
			t.Errorf("single tenant = %t: %v", single, r)
		}
		if a, ok := r[contracts.SecretAWS].(*AWS); !ok || a.cfg.Region != "us-east-1" {
			t.Errorf("AWS = %+v", r[contracts.SecretAWS])
		}
	}
	// A broken AWS setup must not stop a gateway that does not use AWS.
	t.Setenv("AWS_PROFILE", "missing")
	if r, err := NewRouter(t.Context(), true); err == nil || r[contracts.SecretSandbox] == nil || r[contracts.SecretLocalEnv] == nil || r[contracts.SecretAWS] != nil {
		t.Errorf("with a missing AWS profile = %v, %v", r, err)
	}
	Router{}.Evict(tenantA)
}
