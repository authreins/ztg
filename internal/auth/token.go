package auth

import (
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/authreins/ztg/pkg/contracts"
)

// The lifetimes a delegation token may have.
const (
	MinTTL     = 15 * time.Minute
	DefaultTTL = 30 * 24 * time.Hour
	MaxTTL     = 90 * 24 * time.Hour
)

const (
	issuer   = "ztg-control"
	audience = "ztg-runtime"
	// maxTokenBytes keeps a token within common HTTP header limits, and bounds the work
	// done before the signature is checked.
	maxTokenBytes = 8 << 10
)

// ErrInvalidToken is the only thing a caller learns about a refused token.
var ErrInvalidToken = errors.New("agent token is not valid")

// Human is the person behind a shared bot's call.
type Human struct {
	Sub    string   `json:"sub"`
	Groups []string `json:"groups,omitempty"`
}

// Grant describes a token to mint.
type Grant struct {
	Tenant contracts.TenantID
	Agent  contracts.AgentID
	// Subject is the console user who delegates to the agent.
	Subject string
	Human   *Human
	Trigger contracts.Trigger
	// TTL is the lifetime. Zero means DefaultTTL, or MaxTTL if that is shorter.
	TTL time.Duration
	// MaxTTL is the agent's own limit.
	MaxTTL time.Duration
}

// Delegation is what a verified token proves. It says nothing about revocation, which
// the caller must check by ID on every call.
type Delegation struct {
	ID        contracts.TokenID
	Tenant    contracts.TenantID
	Agent     contracts.AgentID
	Subject   string
	Human     *Human
	Trigger   contracts.Trigger
	ExpiresAt time.Time
}

type claims struct {
	jwt.RegisteredClaims
	Actor   actor              `json:"act"`
	Tenant  contracts.TenantID `json:"tid"`
	Human   *Human             `json:"human,omitempty"`
	Trigger contracts.Trigger  `json:"trigger"`
}

type actor struct {
	Sub contracts.AgentID `json:"sub"`
}

// Mint signs an RFC 8693 delegation token for one agent.
func Mint(key SigningKey, g Grant, now time.Time) (string, contracts.TokenID, error) {
	ttl := g.TTL
	if ttl == 0 {
		ttl = min(DefaultTTL, g.MaxTTL)
	}
	switch {
	case ttl < MinTTL || ttl > MaxTTL:
		return "", contracts.TokenID{}, fmt.Errorf("token lifetime %s is outside %s to %s", ttl, MinTTL, MaxTTL)
	case ttl > g.MaxTTL:
		return "", contracts.TokenID{}, fmt.Errorf("token lifetime %s is over the agent's limit of %s", ttl, g.MaxTTL)
	case g.Subject == "":
		return "", contracts.TokenID{}, errors.New("a token needs a subject")
	case g.Human != nil && g.Human.Sub == "":
		return "", contracts.TokenID{}, errors.New("a human needs a subject")
	}
	id := contracts.NewTokenID()
	token := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer: issuer, Subject: g.Subject, Audience: jwt.ClaimStrings{audience}, ID: id.String(),
			IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
		},
		Actor: actor{g.Agent}, Tenant: g.Tenant, Human: g.Human, Trigger: g.Trigger,
	})
	token.Header["kid"] = key.ID
	s, err := token.SignedString(key.private)
	if err != nil {
		return "", contracts.TokenID{}, fmt.Errorf("sign token: %w", err)
	}
	if len(s) > maxTokenBytes {
		return "", contracts.TokenID{}, fmt.Errorf("token has %d bytes, more than %d; use fewer groups", len(s), maxTokenBytes)
	}
	return s, id, nil
}

// Verify checks a token. Once its signature and claims are good, it asks agentInURL which of
// the token's tenant's agents the request's URL names, and refuses a token for any other. An
// agent that the URL does not name for this tenant must be the zero ID. An error from
// agentInURL is returned as it is, because it says nothing about the token.
func Verify(key PublicKey, token string, now time.Time, agentInURL func(contracts.TenantID) (contracts.AgentID, error)) (Delegation, error) {
	d, err := verifyToken(key, token, now)
	if err == nil {
		agent, lookupErr := agentInURL(d.Tenant)
		if lookupErr != nil {
			return Delegation{}, lookupErr
		}
		if agent.IsZero() || agent != d.Agent {
			err = errors.New("belongs to another agent or tenant")
		}
	}
	if err != nil {
		return Delegation{}, fmt.Errorf("%w: %w", ErrInvalidToken, err)
	}
	return d, nil
}

func verifyToken(key PublicKey, token string, now time.Time) (Delegation, error) {
	if len(token) > maxTokenBytes {
		return Delegation{}, errors.New("too long")
	}
	var c claims
	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{jwt.SigningMethodEdDSA.Alg()}),
		jwt.WithIssuer(issuer), jwt.WithAudience(audience), jwt.WithExpirationRequired(),
		jwt.WithTimeFunc(func() time.Time { return now }), jwt.WithStrictDecoding(),
	)
	if _, err := parser.ParseWithClaims(token, &c, func(t *jwt.Token) (any, error) {
		if t.Header["kid"] != key.ID {
			return nil, errors.New("signed by an unknown key")
		}
		return key.key, nil
	}); err != nil {
		return Delegation{}, err
	}
	id, err := contracts.ParseTokenID(c.ID)
	switch {
	case err != nil:
		return Delegation{}, err
	case c.IssuedAt == nil || c.ExpiresAt.Sub(c.IssuedAt.Time) > MaxTTL:
		return Delegation{}, errors.New("lives too long")
	case c.Tenant.IsZero() || c.Actor.Sub.IsZero() || c.Subject == "" || c.Trigger == 0 || c.Human != nil && c.Human.Sub == "":
		return Delegation{}, errors.New("a claim is missing")
	}
	return Delegation{
		ID: id, Tenant: c.Tenant, Agent: c.Actor.Sub, Subject: c.Subject, Human: c.Human, Trigger: c.Trigger, ExpiresAt: c.ExpiresAt.Time,
	}, nil
}
