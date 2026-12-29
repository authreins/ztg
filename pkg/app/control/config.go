package control

import (
	"cmp"
	"errors"
	"fmt"
	"net/url"

	"github.com/authreins/ztg/internal/auth"
)

// Config is what ztg-control needs to start.
type Config struct {
	ListenAddr string
	// PublicURL is where browsers open the console.
	PublicURL string
	// AdminDatabaseURL may change the schema. It is used only to migrate on startup.
	AdminDatabaseURL string
	// DatabasePassword is set for the two restricted roles that everything else uses.
	DatabasePassword string
	MasterKey        []byte

	bcryptCost int // only tests set it
}

// Format hides the secrets, whatever the verb.
func (Config) Format(f fmt.State, _ rune) { _, _ = fmt.Fprint(f, "control.Config(hidden)") }

// ConfigFromEnv reads the ZTG_ variables listed in deploy/oss/.env.example. Its errors
// name every variable that is wrong, but never show a value.
func ConfigFromEnv(getenv func(string) string) (Config, error) {
	cfg := Config{
		ListenAddr:       cmp.Or(getenv("ZTG_LISTEN_ADDR"), ":8080"),
		PublicURL:        cmp.Or(getenv("ZTG_PUBLIC_URL"), "http://localhost:3000"),
		AdminDatabaseURL: getenv("ZTG_ADMIN_DATABASE_URL"),
		DatabasePassword: getenv("ZTG_DATABASE_PASSWORD"),
	}
	var errs []error
	if _, err := roleURL(cfg, appRole); err != nil {
		errs = append(errs, err)
	}
	if cfg.DatabasePassword == "" {
		errs = append(errs, errors.New("ZTG_DATABASE_PASSWORD is not set"))
	}
	var err error
	if cfg.MasterKey, err = auth.ParseMasterKey(getenv("ZTG_MASTER_KEY")); err != nil {
		errs = append(errs, fmt.Errorf("ZTG_MASTER_KEY: %w", err))
	}
	if err := errors.Join(errs...); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

const appRole = "ztg_app"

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
