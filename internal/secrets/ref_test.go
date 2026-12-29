package secrets

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/authreins/ztg/pkg/contracts"
)

func TestProviders(t *testing.T) {
	router := Router{contracts.SecretAWS: &AWS{}, contracts.SecretLocalEnv: LocalEnv{}, contracts.SecretSandbox: Sandbox{}}
	aws := func(name string, settings ...string) contracts.SecretRef {
		ref := contracts.SecretRef{Provider: contracts.SecretAWS, Name: name, Settings: map[string]string{}}
		for i := 0; i < len(settings); i += 2 {
			ref.Settings[settings[i]] = settings[i+1]
		}
		return ref
	}
	env := func(name string) contracts.SecretRef {
		return contracts.SecretRef{Provider: contracts.SecretLocalEnv, Name: name}
	}
	good := map[string]contracts.SecretRef{
		"AWS": aws(secretARN, "role_arn", roleARN), "AWS in China": aws("arn:aws-cn:secretsmanager:cn-north-1:123456789012:secret:a/b-AbCdEf", "role_arn", "arn:aws-cn:iam::123456789012:role/path/ztg"),
		"env": env("ZTG_SECRET_STRIPE_2"), "sandbox": {Provider: contracts.SecretSandbox},
	}
	tried := map[contracts.SecretProvider]bool{}
	refuse := func(name string, ref contracts.SecretRef) {
		t.Helper()
		if err := router.Check(ref); err == nil || strings.Contains(err.Error(), "canary") {
			t.Errorf("%s = %v", name, err)
		}
		ref.ExternalID = "x"
		if _, err := router.Resolve(t.Context(), tenantA, ref); err == nil || strings.Contains(err.Error(), "canary") {
			t.Errorf("%s was looked up: %v", name, err)
		}
	}
	for name, ref := range good {
		if err := router.Check(ref); err != nil {
			t.Errorf("%s = %v", name, err)
		}
		tried[ref.Provider] = true
		// People paste the key anywhere, whatever the provider.
		pasted := ref
		pasted.Name = canary
		refuse(name+" with a key as the name", pasted)
		for _, setting := range append(slices.Collect(maps.Keys(ref.Settings)), "other", canary) {
			pasted = ref
			pasted.Settings = maps.Clone(ref.Settings)
			if pasted.Settings == nil {
				pasted.Settings = map[string]string{}
			}
			pasted.Settings[setting] = canary
			refuse(name+" with a key as the setting "+setting, pasted)
		}
	}
	// Fails for a new provider until it is in the router and among the good pointers.
	for p := contracts.SecretProvider(1); ; p++ {
		if _, err := p.MarshalText(); err != nil {
			break
		}
		if router[p] == nil || !tried[p] {
			t.Errorf("provider %d is not tested", p)
		}
	}
	for name, ref := range map[string]contracts.SecretRef{
		"nothing": {}, "an unknown provider": {Provider: 99}, "AWS with a key after the ARN": aws(secretARN+" "+canary, "role_arn", roleARN),
		"AWS without a role": aws(secretARN), "AWS with a user": aws(secretARN, "role_arn", "arn:aws:iam::123456789012:user/ann"), "AWS with a role as the secret": aws(roleARN, "role_arn", roleARN), "two lines": aws(secretARN+"\n", "role_arn", roleARN),
		"another service": aws("arn:aws:s3:eu-west-1:123456789012:secret:x", "role_arn", roleARN), "a host as the region": aws("arn:aws:secretsmanager:evil.example/:123456789012:secret:x", "role_arn", roleARN), "no region": aws("arn:aws:secretsmanager::123456789012:secret:x", "role_arn", roleARN),
		"AWS with its own external ID": aws(secretARN, "role_arn", roleARN, "external_id", "x"),
		"env of ZTG":                   env("ZTG_MASTER_KEY"), "env without a name": env("ZTG_SECRET_"), "env, two lines": env("ZTG_SECRET_A\n"),
	} {
		refuse(name, ref)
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
