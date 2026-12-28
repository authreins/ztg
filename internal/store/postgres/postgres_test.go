package postgres

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/authreins/ztg/internal/tenant"
	"github.com/authreins/ztg/pkg/contracts"
)

// These tests need a real Postgres (`make dev-up`) and fail without one, because
// skipping them would hide a broken tenant boundary.
var (
	serverURL = cmp.Or(os.Getenv("ZTG_TEST_DATABASE_URL"), "postgres://ztg_admin:ztg_dev_only@127.0.0.1:55432/ztg")
	testURL   string // the admin connection to this run's own database
	passwords = Passwords{App: "ztg_dev_only", Relay: "ztg_dev_only"}
	now       = time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
)

func TestMain(m *testing.M) {
	ctx := context.Background()
	u, drop, err := newDatabase(ctx)
	if err == nil {
		testURL = u
		err = Migrate(ctx, testURL, passwords, now)
	}
	code := 1
	if err != nil {
		fmt.Fprintln(os.Stderr, "prepare the test database (is `make dev-up` running?):", err)
	} else {
		code = m.Run()
	}
	if drop != nil {
		if err := drop(); err != nil {
			fmt.Fprintln(os.Stderr, "drop the test database:", err)
			code = 1
		}
	}
	os.Exit(code)
}

func newDatabase(ctx context.Context) (dbURL string, drop func() error, err error) {
	conn, err := pgx.Connect(ctx, serverURL)
	if err != nil {
		return "", nil, err
	}
	name := "ztg_test_" + strings.ToLower(rand.Text())
	if _, err := conn.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		return "", nil, err
	}
	u, err := url.Parse(serverURL)
	if err != nil {
		return "", nil, err
	}
	u.Path = "/" + name
	return u.String(), func() error {
		// A test's own context is already cancelled when its cleanup runs.
		ctx := context.WithoutCancel(ctx)
		_, err := conn.Exec(ctx, "DROP DATABASE "+name+" WITH (FORCE)")
		return errors.Join(err, conn.Close(ctx))
	}, nil
}

// extraDatabase returns an empty database for one test.
func extraDatabase(t *testing.T) string {
	t.Helper()
	dbURL, drop, err := newDatabase(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := drop(); err != nil {
			t.Error(err)
		}
	})
	return dbURL
}

func urlFor(t *testing.T, role string) string {
	t.Helper()
	u, err := url.Parse(testURL)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword(role, "ztg_dev_only")
	return u.String()
}

func connectAs(t *testing.T, dbURL string) *pgx.Conn {
	t.Helper()
	conn, err := pgx.Connect(t.Context(), dbURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	return conn
}

func openStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(t.Context(), urlFor(t, "ztg_app"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

func openRelay(t *testing.T) *Relay {
	t.Helper()
	r, err := OpenRelay(t.Context(), urlFor(t, "ztg_outbox_relay"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	return r
}

// newTenant returns a new tenant and a context that carries it.
func newTenant(t *testing.T, s *Store) (contracts.TenantID, context.Context) {
	t.Helper()
	id, err := s.CreateTenant(t.Context(), "t-"+strings.ToLower(rand.Text()), "Test")
	if err != nil {
		t.Fatal(err)
	}
	return id, tenant.NewContext(t.Context(), id)
}

// queryStrings reads a query that returns one text column.
func queryStrings(t *testing.T, conn *pgx.Conn, sql string, args ...any) []string {
	t.Helper()
	rows, err := conn.Query(t.Context(), sql, args...)
	if err != nil {
		t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return out
}
