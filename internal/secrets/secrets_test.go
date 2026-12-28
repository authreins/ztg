package secrets

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"

	"github.com/authreins/ztg/pkg/contracts"
	"github.com/authreins/ztg/pkg/ext"
)

const (
	canary    = "sk_canary_4eC39HqLyjWDarjtT1zdp7dc"
	secretARN = "arn:aws:secretsmanager:eu-west-1:123456789012:secret:stripe-AbCdEf"
	roleARN   = "arn:aws:iam::123456789012:role/ztg"
)

var (
	_ ext.SecretResolver = Router{}

	tenantA, tenantB = contracts.NewTenantID(), contracts.NewTenantID()
)

// fakeAWS answers AssumeRole and GetSecretValue over real HTTP.
type fakeAWS struct {
	*httptest.Server
	mu      sync.Mutex
	assumes []url.Values
	// reads holds the Authorization header of each secret read.
	reads  []string
	life   time.Duration
	secret map[string]any
	fail   bool
}

func newFakeAWS(t *testing.T) *fakeAWS {
	f := &fakeAWS{life: 15 * time.Minute, secret: map[string]any{"SecretString": canary}}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		body, _ := io.ReadAll(r.Body)
		if r.Header.Get("X-Amz-Target") == "secretsmanager.GetSecretValue" {
			f.reads = append(f.reads, r.Header.Get("Authorization"))
			w.Header().Set("Content-Type", "application/x-amz-json-1.1")
			if f.fail {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, `{"__type":"AccessDeniedException","Message":"not allowed"}`)
				return
			}
			_ = json.NewEncoder(w).Encode(f.secret)
			return
		}
		form, _ := url.ParseQuery(string(body))
		f.assumes = append(f.assumes, form)
		w.Header().Set("Content-Type", "text/xml")
		_, _ = fmt.Fprintf(w, `<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleResult><Credentials>
			<AccessKeyId>ASIA%d</AccessKeyId><SecretAccessKey>s</SecretAccessKey><SessionToken>t</SessionToken><Expiration>%s</Expiration>
			</Credentials></AssumeRoleResult></AssumeRoleResponse>`, len(f.assumes), time.Now().Add(f.life).UTC().Format(time.RFC3339))
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeAWS) resolver() *AWS {
	return NewAWS(aws.Config{
		Region: "us-east-1", BaseEndpoint: &f.URL,
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: "AKIAZTG", SecretAccessKey: "x"}, nil
		}),
	})
}

func awsRef(externalID string) contracts.SecretRef {
	return contracts.SecretRef{Provider: contracts.SecretAWS, Name: secretARN, RoleARN: roleARN, ExternalID: externalID}
}

func TestAWS(t *testing.T) {
	f := newFakeAWS(t)
	a := f.resolver()
	get := func(tenant contracts.TenantID, ref contracts.SecretRef) {
		t.Helper()
		if got, err := a.Resolve(t.Context(), tenant, ref); err != nil || string(got) != canary {
			t.Fatalf("Resolve = %q, %v", got, err)
		}
	}
	counts := func(step string, assumes, reads int) {
		t.Helper()
		if len(f.assumes) != assumes || len(f.reads) != reads {
			t.Errorf("%s: %d logins and %d secret reads, want %d and %d", step, len(f.assumes), len(f.reads), assumes, reads)
		}
	}
	get(tenantA, awsRef("ext-a"))
	counts("first call", 1, 1)
	form := f.assumes[0]
	if form.Get("ExternalId") != "ext-a" || form.Get("DurationSeconds") != "900" || form.Get("RoleArn") != roleARN || form.Get("RoleSessionName") != "ztg-"+tenantA.String() {
		t.Errorf("AssumeRole = %v", form)
	}
	// The read uses the customer's role, in the secret's own region.
	if !strings.Contains(f.reads[0], "Credential=ASIA1/") || !strings.Contains(f.reads[0], "/eu-west-1/secretsmanager/") {
		t.Errorf("secret read signed as %s", f.reads[0])
	}

	get(tenantA, awsRef("ext-a"))
	counts("the login is reused, the secret is not", 1, 2)

	// The same role under another tenant or external ID must prove itself again.
	get(tenantB, awsRef("ext-a"))
	counts("another tenant", 2, 3)
	get(tenantA, awsRef("ext-b"))
	counts("another external ID", 3, 4)
	other := awsRef("ext-a")
	other.RoleARN += "2"
	get(tenantA, other)
	counts("another role", 4, 5)

	a.Evict(tenantA)
	get(tenantB, awsRef("ext-a"))
	counts("evicting tenant A leaves tenant B alone", 4, 6)
	get(tenantA, awsRef("ext-a"))
	counts("tenant A after eviction", 5, 7)
}

func TestAWSExpiredLoginIsReplaced(t *testing.T) {
	f := newFakeAWS(t)
	f.life = 30 * time.Second // too short to rely on for another call
	a := f.resolver()
	for range 2 {
		if _, err := a.Resolve(t.Context(), tenantA, awsRef("ext-a")); err != nil {
			t.Fatal(err)
		}
	}
	if len(f.assumes) != 2 {
		t.Errorf("%d logins, want a new one for each call", len(f.assumes))
	}
}

func TestAWSConcurrentCallsShareALogin(t *testing.T) {
	f := newFakeAWS(t)
	a := f.resolver()
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if _, err := a.Resolve(t.Context(), tenantA, awsRef("ext-a")); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if len(f.assumes) != 1 || len(f.reads) != 20 {
		t.Errorf("%d logins and %d reads, want 1 and 20", len(f.assumes), len(f.reads))
	}
}

func TestAWSBinarySecret(t *testing.T) {
	f := newFakeAWS(t)
	f.secret = map[string]any{"SecretBinary": base64.StdEncoding.EncodeToString([]byte{0, 1, 2})}
	if got, err := f.resolver().Resolve(t.Context(), tenantA, awsRef("ext-a")); err != nil || !bytes.Equal(got, []byte{0, 1, 2}) {
		t.Errorf("Resolve = %v, %v", got, err)
	}
}

func TestAWSRefusesBadRefs(t *testing.T) {
	f := newFakeAWS(t)
	a := f.resolver()
	for name, edit := range map[string]func(*contracts.SecretRef){
		"no external ID":       func(r *contracts.SecretRef) { r.ExternalID = "" },
		"no role":              func(r *contracts.SecretRef) { r.RoleARN = "" },
		"a key as the role":    func(r *contracts.SecretRef) { r.RoleARN = canary },
		"a key as the secret":  func(r *contracts.SecretRef) { r.Name = canary },
		"another service":      func(r *contracts.SecretRef) { r.Name = "arn:aws:s3:eu-west-1:123456789012:secret:x" },
		"a host as the region": func(r *contracts.SecretRef) { r.Name = "arn:aws:secretsmanager:evil.example/:123456789012:secret:x" },
		"no region":            func(r *contracts.SecretRef) { r.Name = "arn:aws:secretsmanager::123456789012:secret:x" },
	} {
		ref := awsRef("ext-a")
		edit(&ref)
		_, err := a.Resolve(t.Context(), tenantA, ref)
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), canary) {
			t.Errorf("%s: the error repeats the key: %v", name, err)
		}
	}
	if n := len(f.assumes) + len(f.reads); n != 0 {
		t.Errorf("%d requests were sent for refused references", n)
	}
}

func TestLocalEnv(t *testing.T) {
	t.Setenv("ZTG_SECRET_STRIPE", canary)
	t.Setenv("ZTG_MASTER_KEY", "master")
	resolve := func(name string) ([]byte, error) {
		return LocalEnv{}.Resolve(t.Context(), tenantA, contracts.SecretRef{Provider: contracts.SecretLocalEnv, Name: name})
	}
	if got, err := resolve("ZTG_SECRET_STRIPE"); err != nil || string(got) != canary {
		t.Errorf("Resolve = %q, %v", got, err)
	}
	for _, name := range []string{"ZTG_MASTER_KEY", "HOME", "ZTG_SECRET_", "ZTG_SECRET_MISSING", "ztg_secret_stripe", "ZTG_SECRET_STRIPE\n", "", canary} {
		got, err := resolve(name)
		if err == nil || got != nil {
			t.Errorf("Resolve(%q) = %q, want an error", name, got)
		} else if strings.Contains(err.Error(), canary) {
			t.Errorf("the error repeats the key: %v", err)
		}
	}
}

func TestRouter(t *testing.T) {
	t.Setenv("ZTG_SECRET_EMPTY", "")
	r := Router{contracts.SecretSandbox: Sandbox{}, contracts.SecretLocalEnv: LocalEnv{}}
	first, err := r.Resolve(t.Context(), tenantA, contracts.SecretRef{Provider: contracts.SecretSandbox})
	if err != nil || string(first) != SandboxKey {
		t.Fatalf("sandbox = %q, %v", first, err)
	}
	clear(first) // the caller wipes its copy, which must not affect the next call
	if again, _ := r.Resolve(t.Context(), tenantA, contracts.SecretRef{Provider: contracts.SecretSandbox}); string(again) != SandboxKey {
		t.Errorf("second lookup = %q", again)
	}
	for name, err := range map[string]error{
		"provider switched off": func() error { _, err := r.Resolve(t.Context(), tenantA, awsRef("x")); return err }(),
		"no provider":           func() error { _, err := r.Resolve(t.Context(), tenantA, contracts.SecretRef{}); return err }(),
		"no tenant": func() error {
			_, err := r.Resolve(t.Context(), contracts.TenantID{}, contracts.SecretRef{Provider: contracts.SecretSandbox})
			return err
		}(),
		"empty secret": func() error {
			_, err := r.Resolve(t.Context(), tenantA, contracts.SecretRef{Provider: contracts.SecretLocalEnv, Name: "ZTG_SECRET_EMPTY"})
			return err
		}(),
	} {
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestCanaryNeverLeaks runs every path with a planted secret and searches all errors and
// log output for it.
func TestCanaryNeverLeaks(t *testing.T) {
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(old) })
	f := newFakeAWS(t)
	a := f.resolver()
	record := func(v []byte, err error) { slog.Info("resolved", "err", err, "bytes", len(v)) }
	record(a.Resolve(t.Context(), tenantA, awsRef("ext-a")))
	f.fail = true
	record(a.Resolve(t.Context(), tenantA, awsRef("ext-a")))
	// A reply that does not parse must not be quoted in the error.
	f.fail, f.secret = false, map[string]any{"SecretString": []string{canary}}
	record(a.Resolve(t.Context(), tenantA, awsRef("ext-a")))
	f.secret = map[string]any{"SecretBinary": canary + "!"}
	record(a.Resolve(t.Context(), tenantA, awsRef("ext-a")))
	if n := strings.Count(logs.String(), "err="); n != 4 || strings.Count(logs.String(), "err=<nil>") != 1 {
		t.Fatalf("want one success and three failures, got:\n%s", logs.String())
	}
	if strings.Contains(logs.String(), "canary") {
		t.Errorf("the secret leaked:\n%s", logs.String())
	}
}
