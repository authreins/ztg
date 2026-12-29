package auth

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/authreins/ztg/pkg/contracts"
)

var (
	testKeys   = mustKeys(strings.Repeat("k", 32))
	testTenant = contracts.NewTenantID()
	testAgent  = contracts.NewAgentID()
	testNow    = time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
)

func mustKeys(master string) Keys {
	keys, err := DeriveKeys([]byte(master))
	if err != nil {
		panic(err)
	}
	return keys
}

func grant() Grant {
	return Grant{Tenant: testTenant, Agent: testAgent, Subject: "user-1", Trigger: contracts.TriggerCron, MaxTTL: DefaultTTL}
}

func mint(t *testing.T, g Grant) string {
	t.Helper()
	token, _, err := Mint(testKeys.JWT, g, testNow)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func verify(token string, at time.Time) (Delegation, error) {
	return Verify(testKeys.JWT.Public(), token, at, inURL)
}

// inURL is a URL that names testAgent.
func inURL(tenant contracts.TenantID) (contracts.AgentID, error) {
	if tenant != testTenant {
		return contracts.AgentID{}, nil
	}
	return testAgent, nil
}

func TestMintAndVerify(t *testing.T) {
	g := grant()
	g.Human = &Human{Sub: "slack:U1", Groups: []string{"finance"}}
	token, id, err := Mint(testKeys.JWT, g, testNow)
	if err != nil {
		t.Fatal(err)
	}
	d, err := verify(token, testNow.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if d.ID != id || d.Tenant != testTenant || d.Agent != testAgent || d.Subject != "user-1" || d.Trigger != contracts.TriggerCron ||
		d.Human == nil || d.Human.Sub != "slack:U1" || !slices.Equal(d.Human.Groups, []string{"finance"}) || !d.ExpiresAt.Equal(testNow.Add(30*24*time.Hour)) {
		t.Errorf("delegation = %+v", d)
	}

	// The claims must keep the RFC 8693 shape, which other tools read.
	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[1])
	if err != nil {
		t.Fatal(err)
	}
	var raw struct {
		Sub string `json:"sub"`
		Act struct {
			Sub string `json:"sub"`
		} `json:"act"`
	}
	if err := json.Unmarshal(payload, &raw); err != nil || raw.Sub != "user-1" || raw.Act.Sub != testAgent.String() {
		t.Errorf("claims = %s, %v", payload, err)
	}
}

func TestTokenLifetime(t *testing.T) {
	for _, tt := range []struct {
		name     string
		ttl, max time.Duration
		want     time.Duration // zero means refused
	}{
		{"default", 0, MaxTTL, DefaultTTL},
		{"default under a lower agent limit", 0, time.Hour, time.Hour},
		{"shortest", MinTTL, MaxTTL, MinTTL},
		{"longest", MaxTTL, MaxTTL, MaxTTL},
		{"too short", MinTTL - time.Second, MaxTTL, 0},
		{"too long", MaxTTL + time.Second, MaxTTL + time.Hour, 0},
		{"over the agent's limit", 2 * time.Hour, time.Hour, 0},
		{"no agent limit given", time.Hour, 0, 0},
		{"negative", -time.Hour, MaxTTL, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := grant()
			g.TTL, g.MaxTTL = tt.ttl, tt.max
			token, _, err := Mint(testKeys.JWT, g, testNow)
			if tt.want == 0 {
				if err == nil {
					t.Error("minted, want an error")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := verify(token, testNow.Add(tt.want-time.Second)); err != nil {
				t.Errorf("refused before it expires: %v", err)
			}
			if _, err := verify(token, testNow.Add(tt.want)); !errors.Is(err, ErrInvalidToken) {
				t.Errorf("after it expires: %v, want ErrInvalidToken", err)
			}
		})
	}
}

func TestMintRefuses(t *testing.T) {
	for name, edit := range map[string]func(*Grant){
		"no tenant":              func(g *Grant) { g.Tenant = contracts.TenantID{} },
		"no agent":               func(g *Grant) { g.Agent = contracts.AgentID{} },
		"no subject":             func(g *Grant) { g.Subject = "" },
		"no trigger":             func(g *Grant) { g.Trigger = 0 },
		"groups without a human": func(g *Grant) { g.Human = &Human{Groups: []string{"finance"}} },
		"token too large":        func(g *Grant) { g.Human = &Human{Sub: "u", Groups: slices.Repeat([]string{"some-group"}, 2000)} },
	} {
		g := grant()
		edit(&g)
		if _, _, err := Mint(testKeys.JWT, g, testNow); err == nil {
			t.Errorf("%s: minted, want an error", name)
		}
	}
}

// forge signs any claims with any method, starting from a valid token's claims.
func forge(t *testing.T, method jwt.SigningMethod, key any, kid string, edit func(jwt.MapClaims)) string {
	t.Helper()
	claims := jwt.MapClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(mint(t, grant()), claims); err != nil {
		t.Fatal(err)
	}
	if edit != nil {
		edit(claims)
	}
	token := jwt.NewWithClaims(method, claims)
	token.Header["kid"] = kid
	s, err := token.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestVerifyRefuses(t *testing.T) {
	good := testKeys.JWT
	eddsa := func(edit func(jwt.MapClaims)) string {
		return forge(t, jwt.SigningMethodEdDSA, good.private, good.ID, edit)
	}
	if _, err := verify(eddsa(nil), testNow); err != nil {
		t.Fatalf("the unedited forgery must pass, or the cases below prove nothing: %v", err)
	}
	pub := []byte(good.private.Public().(ed25519.PublicKey))
	valid := mint(t, grant())
	parts := strings.Split(valid, ".")
	other := mustKeys(strings.Repeat("x", 32))
	set := func(k string, v any) string { return eddsa(func(c jwt.MapClaims) { c[k] = v }) }
	del := func(k string) string { return eddsa(func(c jwt.MapClaims) { delete(c, k) }) }
	for name, token := range map[string]string{
		"alg none":                    forge(t, jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, good.ID, nil),
		"HS256 with the public key":   forge(t, jwt.SigningMethodHS256, pub, good.ID, nil),
		"signature removed":           parts[0] + "." + parts[1] + ".",
		"another master key":          forge(t, jwt.SigningMethodEdDSA, other.JWT.private, good.ID, nil),
		"ZTG's policy key":            forge(t, jwt.SigningMethodEdDSA, testKeys.Policy.private, good.ID, nil),
		"unknown key ID":              forge(t, jwt.SigningMethodEdDSA, good.private, "other", nil),
		"wrong audience":              set("aud", "ztg-control"),
		"extra audience":              set("aud", []string{"other", "x"}),
		"no audience":                 del("aud"),
		"wrong issuer":                set("iss", "evil"),
		"no issuer":                   del("iss"),
		"no expiry":                   del("exp"),
		"expired":                     set("exp", testNow.Unix()-1),
		"lives longer than 90 days":   set("exp", testNow.Add(91*24*time.Hour).Unix()),
		"no issue time":               del("iat"),
		"another agent":               set("act", map[string]string{"sub": contracts.NewAgentID().String()}),
		"no agent":                    del("act"),
		"agent only as subject":       eddsa(func(c jwt.MapClaims) { c["sub"] = testAgent.String(); delete(c, "act") }),
		"another tenant":              set("tid", contracts.NewTenantID().String()),
		"no tenant":                   del("tid"),
		"no token ID":                 del("jti"),
		"no trigger":                  del("trigger"),
		"unknown trigger":             set("trigger", "admin"),
		"no subject":                  del("sub"),
		"groups without a human":      set("human", map[string]any{"groups": []string{"finance"}}),
		"payload changed":             parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(`{}`)) + "." + parts[2],
		"empty":                       "",
		"validly signed but too long": set("sub", strings.Repeat("a", maxTokenBytes)),
	} {
		if d, err := verify(token, testNow); !errors.Is(err, ErrInvalidToken) || d.Agent != (contracts.AgentID{}) {
			t.Errorf("%s: %+v, %v, want ErrInvalidToken", name, d, err)
		}
	}
	// The key's type would stop these too. The algorithm must be refused before any key is
	// looked at.
	for name, token := range map[string]string{
		"alg none": forge(t, jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, good.ID, nil),
		"HS256":    forge(t, jwt.SigningMethodHS256, pub, good.ID, nil),
	} {
		if _, err := verify(token, testNow); err == nil || !strings.Contains(err.Error(), "signing method") {
			t.Errorf("%s: %v, want the signing method refused", name, err)
		}
	}
	if _, err := Verify(PublicKey{}, forge(t, jwt.SigningMethodEdDSA, good.private, "", nil), testNow, inURL); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("empty key: %v, want ErrInvalidToken", err)
	}
	// The URL may name nobody, or it may not be known right now whom it names.
	nobody := func(contracts.TenantID) (contracts.AgentID, error) { return contracts.AgentID{}, nil }
	for name, token := range map[string]string{"a good token": forge(t, jwt.SigningMethodEdDSA, good.private, good.ID, nil), "a token for nobody": set("act", nil)} {
		if _, err := Verify(good.Public(), token, testNow, nobody); !errors.Is(err, ErrInvalidToken) {
			t.Errorf("a URL for nobody with %s: %v, want ErrInvalidToken", name, err)
		}
	}
	// The lookup is not the only thing that stops a token without a tenant or an agent.
	for _, claim := range []string{"tid", "act"} {
		if _, err := Verify(good.Public(), del(claim), testNow, func(contracts.TenantID) (contracts.AgentID, error) {
			t.Errorf("a token without %s led to a lookup", claim)
			return testAgent, nil
		}); !errors.Is(err, ErrInvalidToken) {
			t.Errorf("without %s: %v", claim, err)
		}
	}
	down := errors.New("down")
	unknown := func(contracts.TenantID) (contracts.AgentID, error) { return testAgent, down }
	if d, err := Verify(good.Public(), forge(t, jwt.SigningMethodEdDSA, good.private, good.ID, nil), testNow, unknown); !errors.Is(err, down) || errors.Is(err, ErrInvalidToken) || !d.Agent.IsZero() {
		t.Errorf("a failed lookup = %+v, %v", d, err)
	}
	// Nobody may make the gateway look up a tenant without a valid token.
	if _, err := Verify(good.Public(), set("exp", testNow.Unix()-1), testNow, func(contracts.TenantID) (contracts.AgentID, error) {
		t.Error("an expired token led to a lookup")
		return testAgent, nil
	}); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("expired: %v", err)
	}
}
