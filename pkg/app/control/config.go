package control

import (
	"cmp"
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/authreins/ztg/internal/auth"
	"github.com/authreins/ztg/internal/bus/redis"
	"github.com/authreins/ztg/internal/httpjson"
	"github.com/authreins/ztg/internal/proxy"
)

// Config is what ztg-control needs to start.
type Config struct {
	ListenAddr string
	// PublicURL is where browsers open the console.
	PublicURL string
	// GatewayURL is where agents reach ztg-runtime. The console shows it to people who connect
	// an agent.
	GatewayURL string
	// AdminDatabaseURL may change the schema. It is used only to migrate on startup.
	AdminDatabaseURL string
	// DatabasePassword is set for the two restricted roles that everything else uses.
	DatabasePassword string
	RedisURL         string
	MasterKey        []byte
	// AllowPrivateUpstreams lets connectors reach private networks and use http://. It is
	// refused for a gateway with several tenants.
	AllowPrivateUpstreams bool

	// Only tests set these.
	bcryptCost    int
	maintainPause time.Duration
	livePing      time.Duration
}

// Format hides the secrets, whatever the verb.
func (Config) Format(f fmt.State, _ rune) { _, _ = fmt.Fprint(f, "control.Config(hidden)") }

// ConfigFromEnv reads the variables listed in deploy/oss/.env.example. Its errors
// name every variable that is wrong, but never show a value.
func ConfigFromEnv(getenv func(string) string) (Config, error) {
	cfg := Config{
		ListenAddr:       cmp.Or(getenv("ZTG_LISTEN_ADDR"), ":8080"),
		PublicURL:        cmp.Or(getenv("ZTG_PUBLIC_URL"), "http://localhost:3000"),
		AdminDatabaseURL: getenv("ZTG_ADMIN_DATABASE_URL"),
		DatabasePassword: getenv("ZTG_DATABASE_PASSWORD"),
		RedisURL:         getenv("ZTG_REDIS_URL"),
	}
	var errs []error
	var err error
	if cfg.GatewayURL, err = httpjson.Origin(cmp.Or(getenv("ZTG_GATEWAY_URL"), "http://localhost:8443")); err != nil {
		errs = append(errs, errors.New("ZTG_GATEWAY_URL must start with https:// or http://"))
	}
	if _, err := roleURL(cfg, appRole); err != nil {
		errs = append(errs, err)
	}
	if cfg.DatabasePassword == "" {
		errs = append(errs, errors.New("ZTG_DATABASE_PASSWORD is not set"))
	}
	if _, err := redis.ParseURL(cfg.RedisURL); err != nil {
		errs = append(errs, fmt.Errorf("ZTG_REDIS_URL: %w", err))
	}
	if cfg.AllowPrivateUpstreams, err = proxy.AllowPrivate(getenv("ALLOW_PRIVATE_UPSTREAMS")); err != nil {
		errs = append(errs, err)
	}
	if cfg.MasterKey, err = auth.ParseMasterKey(getenv("ZTG_MASTER_KEY")); err != nil {
		errs = append(errs, fmt.Errorf("ZTG_MASTER_KEY: %w", err))
	}
	if err := errors.Join(errs...); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

const (
	appRole   = "ztg_app"
	relayRole = "ztg_outbox_relay"
)

// roleURL is the admin URL with a restricted role signed in instead.
func roleURL(cfg Config, role string) (string, error) {
	u, err := url.Parse(cfg.AdminDatabaseURL)
	if err != nil || u.Scheme != "postgres" && u.Scheme != "postgresql" || u.Query().Has("user") || u.Query().Has("password") {
		// The cause stays out, because it can quote the password.
		return "", errors.New("ZTG_ADMIN_DATABASE_URL must look like postgres://user:password@host/database")
	}
	u.User = url.UserPassword(role, cfg.DatabasePassword)
	return u.String(), nil
}
