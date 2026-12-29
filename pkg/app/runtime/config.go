package runtime

import (
	"cmp"
	"errors"
	"fmt"
	"time"

	"github.com/authreins/ztg/internal/auth"
	"github.com/authreins/ztg/internal/bus/redis"
	"github.com/authreins/ztg/internal/proxy"
)

// Config is what ztg-runtime needs to start.
type Config struct {
	ListenAddr string
	RedisURL   string
	// Keys verify tokens, policies and approvals. The runtime never gets a private key.
	Keys auth.PublicKeys
	// AllowPrivateUpstreams lets connectors reach private networks and use http://. It is
	// refused for a gateway with several tenants.
	AllowPrivateUpstreams bool

	// Only tests set these.
	pollPause, beatPause, hold time.Duration
}

// Format hides the Redis password, whatever the verb.
func (Config) Format(f fmt.State, _ rune) { _, _ = fmt.Fprint(f, "runtime.Config(hidden)") }

// ConfigFromEnv reads the variables listed in deploy/oss/.env.example. Its errors name every
// variable that is wrong, but never show a value.
func ConfigFromEnv(getenv func(string) string) (Config, error) {
	cfg := Config{ListenAddr: cmp.Or(getenv("ZTG_RUNTIME_LISTEN_ADDR"), ":8443"), RedisURL: getenv("ZTG_REDIS_URL")}
	var errs []error
	if _, err := redis.ParseURL(cfg.RedisURL); err != nil {
		errs = append(errs, fmt.Errorf("ZTG_REDIS_URL: %w", err))
	}
	var err error
	if cfg.Keys, err = auth.ParsePublicKeys(getenv("ZTG_RUNTIME_KEYS")); err != nil {
		errs = append(errs, fmt.Errorf("ZTG_RUNTIME_KEYS: %w", err))
	}
	if cfg.AllowPrivateUpstreams, err = proxy.AllowPrivate(getenv("ALLOW_PRIVATE_UPSTREAMS")); err != nil {
		errs = append(errs, err)
	}
	if getenv("ZTG_MASTER_KEY") != "" {
		// Whoever breaks into a runtime could otherwise sign policies and approvals.
		errs = append(errs, errors.New("ZTG_MASTER_KEY must not be set for ztg-runtime: it needs only ZTG_RUNTIME_KEYS"))
	}
	if err := errors.Join(errs...); err != nil {
		return Config{}, err
	}
	return cfg, nil
}
