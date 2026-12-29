package postgres

import (
	"errors"
	"io/fs"
	"path"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/authreins/ztg/pkg/contracts"
)

func wantCode(t *testing.T, err error, code string) {
	t.Helper()
	if pgErr, ok := errors.AsType[*pgconn.PgError](err); !ok || pgErr.Code != code {
		t.Errorf("error = %v, want Postgres code %s", err, code)
	}
}

const (
	noPrivilege = "42501" // also what row-level security reports for a refused write
	checkFailed = "23514"
	fkFailed    = "23503"
)

// The catalog tests cover every table there is, so a new one cannot forget the rules.

func TestEveryTableForcesRowSecurity(t *testing.T) {
	conn := connectAs(t, testURL)
	missing := queryStrings(t, conn, `SELECT relname::text FROM pg_class
		WHERE relnamespace = 'public'::regnamespace AND relkind IN ('r', 'p') AND relname <> 'schema_migrations'
		AND NOT (relrowsecurity AND relforcerowsecurity)`)
	if len(missing) > 0 {
		t.Errorf("tables without forced row-level security: %v", missing)
	}
}

func TestEveryPolicyIsScopedToTheTenant(t *testing.T) {
	conn := connectAs(t, testURL)
	const setting = `NULLIF(current_setting('app.current_tenant_id'::text, true), ''::text))::uuid`
	bad := queryStrings(t, conn, `SELECT tablename || '.' || policyname FROM pg_policies WHERE schemaname = 'public'
		AND (roles = '{ztg_app}' AND strpos(qual, $1) > 0 AND with_check = qual) IS NOT TRUE`, setting)
	slices.Sort(bad)
	want := []string{"outbox_events.relay_marks", "outbox_events.relay_reads", "tenants.lookup_reads"}
	if !slices.Equal(bad, want) {
		t.Errorf("policies that cross tenants = %v, want only %v", bad, want)
	}
}

func TestEveryForeignKeyIncludesTheTenant(t *testing.T) {
	conn := connectAs(t, testURL)
	bad := queryStrings(t, conn, `SELECT conrelid::regclass || '.' || conname FROM pg_constraint c
		WHERE contype = 'f' AND connamespace = 'public'::regnamespace AND NOT EXISTS (
			SELECT 1 FROM pg_attribute a WHERE a.attrelid = c.conrelid AND a.attnum = ANY (c.conkey) AND a.attname = 'tenant_id')`)
	if len(bad) > 0 {
		t.Errorf("foreign keys without tenant_id: %v", bad)
	}
}

// TestGrants lists every privilege the restricted roles hold, so any change to them
// shows up here.
func TestGrants(t *testing.T) {
	conn := connectAs(t, testURL)
	got := queryStrings(t, conn, `
		WITH rel AS (
			SELECT oid, relname FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relkind IN ('r', 'p', 'v', 'S')
		), roles AS (
			SELECT unnest(ARRAY['ztg_app', 'ztg_outbox_relay', 'ztg_tenant_lookup']) AS role
		), whole AS (
			SELECT role, relname, priv FROM rel, roles, unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE', 'REFERENCES', 'TRIGGER', 'MAINTAIN']) priv
			WHERE has_table_privilege(role, oid, priv)
		), cols AS (
			SELECT role, relname, priv || '(' || string_agg(attname, ',' ORDER BY attname) || ')' AS priv
			FROM rel JOIN pg_attribute a ON a.attrelid = rel.oid AND attnum > 0 AND NOT attisdropped, roles, unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'REFERENCES']) priv
			WHERE has_column_privilege(role, rel.oid, attnum, priv) AND NOT has_table_privilege(role, rel.oid, priv)
			GROUP BY role, relname, priv
		)
		SELECT role || ' ' || relname || ' ' || string_agg(priv, ' ' ORDER BY priv)
		FROM (SELECT * FROM whole UNION ALL SELECT * FROM cols) g GROUP BY role, relname ORDER BY 1`)
	want := []string{
		"ztg_app agent_pack_attachments DELETE INSERT SELECT UPDATE",
		"ztg_app agent_tokens INSERT SELECT",
		"ztg_app agents DELETE INSERT SELECT UPDATE",
		"ztg_app audit_heads INSERT SELECT UPDATE",
		"ztg_app audit_logs INSERT SELECT",
		"ztg_app connector_profiles DELETE INSERT SELECT UPDATE",
		"ztg_app connectors DELETE INSERT SELECT UPDATE",
		"ztg_app hitl_tickets INSERT SELECT UPDATE",
		"ztg_app login_attempts DELETE INSERT SELECT UPDATE",
		"ztg_app outbox_events INSERT SELECT(id)",
		"ztg_app policy_packs DELETE INSERT SELECT UPDATE",
		"ztg_app policy_versions INSERT SELECT",
		"ztg_app quota_reservations INSERT SELECT UPDATE",
		"ztg_app revocations INSERT SELECT UPDATE(lifted_at,lifted_by,version)",
		"ztg_app sessions DELETE INSERT SELECT",
		"ztg_app tenant_policy_state INSERT SELECT UPDATE",
		"ztg_app tenants INSERT SELECT UPDATE(name,status)",
		"ztg_app users DELETE INSERT SELECT UPDATE",
		"ztg_outbox_relay outbox_events SELECT UPDATE(published_at)",
		"ztg_tenant_lookup tenants SELECT(id,slug,status)",
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("grants:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestRolesAreRestricted(t *testing.T) {
	conn := connectAs(t, testURL)
	got := queryStrings(t, conn, `SELECT rolname || CASE WHEN rolcanlogin THEN ' login' ELSE '' END FROM pg_roles
		WHERE rolname LIKE 'ztg\_%' AND rolname <> current_user
		AND NOT (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication) ORDER BY rolname`)
	want := []string{"ztg_app login", "ztg_outbox_relay login", "ztg_tenant_lookup"}
	if !slices.Equal(got, want) {
		t.Errorf("restricted roles = %v, want %v", got, want)
	}
	if m := queryStrings(t, conn, `SELECT member::regrole || ' in ' || roleid::regrole FROM pg_auth_members WHERE member::regrole::text LIKE 'ztg\_%' AND member <> current_user::regrole`); len(m) > 0 {
		t.Errorf("restricted roles are members of other roles: %v", m)
	}
}

func TestLookupFunctionIsSafe(t *testing.T) {
	admin := connectAs(t, testURL)
	got := queryStrings(t, admin, `SELECT concat_ws(' | ', p.oid::regprocedure, p.proowner::regrole, array_to_string(proconfig, ','), pg_get_function_result(p.oid))
		FROM pg_proc p WHERE pronamespace = 'public'::regnamespace AND prosecdef`)
	want := []string{"lookup_tenant(text) | ztg_tenant_lookup | search_path=pg_catalog, public | TABLE(tenant_id uuid, slug text, status text)"}
	if !slices.Equal(got, want) {
		t.Errorf("SECURITY DEFINER functions = %q, want %q", got, want)
	}
	got = queryStrings(t, admin, `SELECT r.rolname || ' ' || p.proname FROM pg_proc p, pg_roles r
		WHERE p.pronamespace = 'public'::regnamespace AND r.rolname IN ('ztg_app', 'ztg_outbox_relay', 'pg_monitor')
		AND has_function_privilege(r.oid, p.oid, 'EXECUTE')`)
	if !slices.Equal(got, []string{"ztg_app lookup_tenant"}) {
		t.Errorf("functions that unprivileged roles can run = %v, want only ztg_app lookup_tenant", got)
	}

	// A temporary table must not replace the real one inside the function.
	s := openStore(t)
	id, _ := newTenant(t, s)
	var slug string
	if err := admin.QueryRow(t.Context(), "SELECT slug FROM tenants WHERE id = $1", id).Scan(&slug); err != nil {
		t.Fatal(err)
	}
	app := connectAs(t, urlFor(t, "ztg_app"))
	if _, err := app.Exec(t.Context(), "CREATE TEMP TABLE tenants AS SELECT gen_random_uuid() AS id, $1::text AS slug, 'active'::text AS status", slug); err != nil {
		t.Fatal(err)
	}
	var found contracts.TenantID
	if err := app.QueryRow(t.Context(), "SELECT tenant_id FROM public.lookup_tenant($1)", slug).Scan(&found); err != nil || found != id {
		t.Errorf("lookup with a fake temp table = %v, %v, want %v", found, err, id)
	}
}

func TestSchemaRefusesBadRows(t *testing.T) {
	s := openStore(t)
	a, _ := newTenant(t, s)
	b, _ := newTenant(t, s)
	admin := connectAs(t, testURL)
	const (
		agent     = `INSERT INTO agents (tenant_id, id, slug, name, caller_mode, max_token_ttl) VALUES ($1, gen_random_uuid(), 's' || substr(md5(random()::text), 1, 8), 'n', 'autonomous', $2)`
		connector = `INSERT INTO connectors (tenant_id, id, slug, kind, profile, base_url, secret_provider, secret_ref, secret_settings) VALUES ($1, gen_random_uuid(), 's' || substr(md5(random()::text), 1, 8), 'mcp', 'stripe', $2, $3, $4, $5)`
		arn       = "arn:aws:secretsmanager:us-east-1:123456789012:secret:stripe/live-AbCdEf"
		role      = "arn:aws:iam::123456789012:role/ztg"
		site      = "https://mcp.stripe.com"
	)
	key := "sk_" + "live_4eC39HqLyjWDarjtT1zdp7dc"
	settings := func(role string) map[string]string { return map[string]string{"role_arn": role} }
	none := map[string]string{}
	tests := []struct {
		name, sql string
		args      []any
		code      string // empty means accepted
	}{
		{"shortest token TTL", agent, []any{a, 900}, ""},
		{"longest token TTL", agent, []any{a, 7776000}, ""},
		{"token TTL too short", agent, []any{a, 899}, checkFailed},
		{"token TTL too long", agent, []any{a, 7776001}, checkFailed},
		{"AWS secret", connector, []any{a, site, "aws_secrets_manager", arn, settings(role)}, ""},
		{"AWS secret without a role", connector, []any{a, site, "aws_secrets_manager", arn, none}, checkFailed},
		{"AWS secret without an ARN", connector, []any{a, site, "aws_secrets_manager", nil, settings(role)}, checkFailed},
		{"API key instead of an ARN", connector, []any{a, site, "aws_secrets_manager", key, settings(role)}, checkFailed},
		{"API key instead of a role", connector, []any{a, site, "aws_secrets_manager", arn, settings(key)}, checkFailed},
		{"AWS secret with another setting", connector, []any{a, site, "aws_secrets_manager", arn, map[string]string{"role_arn": role, "key": key}}, checkFailed},
		{"AWS secret with a list as the role", connector, []any{a, site, "aws_secrets_manager", arn, map[string][]string{"role_arn": {role}}}, checkFailed},
		{"env variable with a setting", connector, []any{a, site, "local_env", "ZTG_SECRET_STRIPE", settings(role)}, checkFailed},
		{"sandbox with a setting", connector, []any{a, site, "mock_sandbox", nil, settings(key)}, checkFailed},
		{"env variable", connector, []any{a, site, "local_env", "ZTG_SECRET_STRIPE", none}, ""},
		{"env variable that is ZTG's own", connector, []any{a, site, "local_env", "ZTG_MASTER_KEY", none}, checkFailed},
		{"env variable missing", connector, []any{a, site, "local_env", nil, none}, checkFailed},
		{"API key instead of a variable", connector, []any{a, site, "local_env", key, none}, checkFailed},
		{"sandbox", connector, []any{a, site, "mock_sandbox", nil, none}, ""},
		{"sandbox with an API key", connector, []any{a, site, "mock_sandbox", key, none}, checkFailed},
		{"URL with a path", connector, []any{a, site + "/v2/mcp", "mock_sandbox", nil, none}, ""},
		{"URL with a password", connector, []any{a, "https://user:" + key + "@example.com", "mock_sandbox", nil, none}, checkFailed},
		{"URL with a query", connector, []any{a, site + "/?api_key=" + key, "mock_sandbox", nil, none}, checkFailed},
		{"URL that is not HTTP", connector, []any{a, "file:///etc/passwd", "mock_sandbox", nil, none}, checkFailed},
		{
			"revocation of another tenant's agent",
			`WITH x AS (INSERT INTO agents (tenant_id, id, slug, name, caller_mode) VALUES ($1, '0190a000-0000-7000-8000-0000000000aa', 'x', 'x', 'autonomous'))
			INSERT INTO revocations (tenant_id, id, scope, agent_id, version) VALUES ($2, gen_random_uuid(), 'agent', '0190a000-0000-7000-8000-0000000000aa', 1)`,
			[]any{a, b}, fkFailed,
		},
		{"agent revocation without an agent", `INSERT INTO revocations (tenant_id, id, scope, version) VALUES ($1, gen_random_uuid(), 'agent', 1)`, []any{a}, checkFailed},
		{"tenant revocation", `INSERT INTO revocations (tenant_id, id, scope, version) VALUES ($1, gen_random_uuid(), 'tenant', 1)`, []any{a}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := admin.Exec(t.Context(), tt.sql, tt.args...)
			if tt.code != "" {
				wantCode(t, err, tt.code)
			} else if err != nil {
				t.Errorf("refused: %v", err)
			}
		})
	}
}

// TestMigrateKeepsRoles has a connector from before a secret had settings.
func TestMigrateKeepsRoles(t *testing.T) {
	dbURL := extraDatabase(t)
	old := fstest.MapFS{}
	names, err := fs.Glob(migrationFiles, "migrations/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		if data, err := migrationFiles.ReadFile(name); err != nil {
			t.Fatal(err)
		} else if name < "migrations/0009" {
			old[path.Base(name)] = &fstest.MapFile{Data: data}
		}
	}
	if err := migrate(t.Context(), dbURL, old, passwords, now); err != nil {
		t.Fatal(err)
	}
	conn := connectAs(t, dbURL)
	if _, err := conn.Exec(t.Context(), `WITH t AS (INSERT INTO tenants (id, slug, name) VALUES (gen_random_uuid(), 'old', 'old') RETURNING id)
		INSERT INTO connectors (tenant_id, id, slug, kind, base_url, secret_provider, secret_ref, aws_role_arn)
		SELECT id, gen_random_uuid(), 'aws', 'mcp', 'https://a.example', 'aws_secrets_manager', 'arn:aws:secretsmanager:us-east-1:123456789012:secret:a-AbCdEf', 'arn:aws:iam::123456789012:role/ztg' FROM t
		UNION ALL SELECT id, gen_random_uuid(), 'env', 'mcp', 'https://a.example', 'local_env', 'ZTG_SECRET_A', NULL FROM t`); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(t.Context(), dbURL, passwords, now); err != nil {
		t.Fatal(err)
	}
	got := queryStrings(t, conn, "SELECT slug || ' ' || secret_settings FROM connectors ORDER BY slug")
	if want := []string{`aws {"role_arn": "arn:aws:iam::123456789012:role/ztg"}`, "env {}"}; !slices.Equal(got, want) {
		t.Errorf("connectors = %q, want %q", got, want)
	}
}

func TestMigrate(t *testing.T) {
	dbURL := extraDatabase(t)

	// Replicas that start together must not collide.
	errs := make(chan error)
	for range 5 {
		go func() { errs <- Migrate(t.Context(), dbURL, passwords, now) }()
	}
	for range 5 {
		if err := <-errs; err != nil {
			t.Errorf("concurrent migrate: %v", err)
		}
	}

	run := func(files fstest.MapFS) error { return migrate(t.Context(), dbURL, files, passwords, now) }
	good := fstest.MapFS{"0002_a.sql": {Data: []byte("CREATE TABLE a (); CREATE TABLE b ();")}}
	if err := run(good); err != nil {
		t.Fatal(err)
	}
	if err := run(good); err != nil {
		t.Errorf("second run: %v", err)
	}
	if err := run(fstest.MapFS{"0002_a.sql": {Data: []byte("CREATE TABLE c ();")}}); err == nil {
		t.Error("an edited migration was accepted")
	}
	if err := run(fstest.MapFS{"0003_b.sql": {Data: []byte("CREATE TABLE d (); SELECT 1/0;")}}); err == nil {
		t.Error("a failing migration was accepted")
	}
	conn := connectAs(t, dbURL)
	if left := queryStrings(t, conn, "SELECT relname::text FROM pg_class WHERE relname IN ('c', 'd')"); len(left) > 0 {
		t.Errorf("rejected migrations left tables behind: %v", left)
	}
	if err := Migrate(t.Context(), dbURL, Passwords{App: "x"}, now); err == nil {
		t.Error("a missing relay password was accepted")
	}
}

// The roles belong to the whole server, so the lock inside one database does not cover them.
func TestMigrateTwoDatabasesAtOnce(t *testing.T) {
	dbs := []string{extraDatabase(t), extraDatabase(t), extraDatabase(t)}
	for range 5 {
		errs := make(chan error)
		for _, db := range dbs {
			go func() { errs <- Migrate(t.Context(), db, passwords, now) }()
		}
		for range dbs {
			if err := <-errs; err != nil {
				t.Errorf("migrate: %v", err)
			}
		}
	}
}

func TestAuditPartitions(t *testing.T) {
	dbURL := extraDatabase(t)
	// 20:00 on Dec 31 in New York is already January in UTC.
	at := time.Date(2027, 1, 1, 1, 0, 0, 0, time.UTC)
	conn := connectAs(t, dbURL)
	if _, err := conn.Exec(t.Context(), "SET TimeZone = 'America/New_York'"); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(t.Context(), dbURL, passwords, at); err != nil {
		t.Fatal(err)
	}
	id := contracts.NewTenantID()
	if _, err := conn.Exec(t.Context(), "INSERT INTO tenants (id, slug, name) VALUES ($1, 'x', 'x')", id); err != nil {
		t.Fatal(err)
	}
	insert := func(at time.Time) string {
		t.Helper()
		var part string
		err := conn.QueryRow(t.Context(), `INSERT INTO audit_logs (tenant_id, event_id, occurred_at, seq, prev_hash, row_hash, payload, row_sig, kid)
			VALUES ($1, gen_random_uuid(), $2, 1, sha256(''), sha256(''), '', sha512(''), 'k') RETURNING tableoid::regclass::text`, id, at).Scan(&part)
		if err != nil {
			t.Fatal(err)
		}
		return part
	}
	for _, tt := range []struct {
		at   time.Time
		want string
	}{
		{time.Date(2026, 12, 31, 23, 59, 59, 0, time.UTC), "audit_logs_default"},
		{time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), "audit_logs_2027_01"},
		{time.Date(2028, 1, 31, 23, 59, 59, 0, time.UTC), "audit_logs_2028_01"},
		{time.Date(2028, 3, 1, 0, 0, 0, 0, time.UTC), "audit_logs_default"},
	} {
		if got := insert(tt.at); got != tt.want {
			t.Errorf("row at %s went to %s, want %s", tt.at, got, tt.want)
		}
	}

	// March 2028 already has a row in the default partition. The next start must skip
	// it, still create the months around it, and lose nothing. The session's own time
	// zone must not move the boundaries either.
	if _, err := conn.Exec(t.Context(), "SELECT create_audit_partitions($1, 12)", time.Date(2027, 6, 15, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if got := insert(time.Date(2028, 2, 1, 0, 0, 0, 0, time.UTC)); got != "audit_logs_2028_02" {
		t.Errorf("February went to %s", got)
	}
	if got := insert(time.Date(2028, 3, 2, 0, 0, 0, 0, time.UTC)); got != "audit_logs_default" {
		t.Errorf("March went to %s", got)
	}
	if got := insert(time.Date(2028, 4, 1, 0, 0, 0, 0, time.UTC)); got != "audit_logs_2028_04" {
		t.Errorf("April went to %s", got)
	}
	if bad := queryStrings(t, conn, `SELECT relname::text FROM pg_class WHERE relname LIKE 'audit\_logs\_2%' AND relkind = 'r' AND NOT (relrowsecurity AND relforcerowsecurity)`); len(bad) > 0 {
		t.Errorf("partitions without forced row-level security: %v", bad)
	}
}

func TestOpenRefusesUnsafeRoles(t *testing.T) {
	if _, err := Open(t.Context(), testURL); !errors.Is(err, ErrUnsafeRole) {
		t.Errorf("Open as a superuser = %v, want ErrUnsafeRole", err)
	}
	if _, err := OpenRelay(t.Context(), testURL); !errors.Is(err, ErrUnsafeRole) {
		t.Errorf("OpenRelay as a superuser = %v, want ErrUnsafeRole", err)
	}
	admin := connectAs(t, testURL)
	role := "bypass" + strings.TrimPrefix(admin.Config().Database, "ztg_test")
	if _, err := admin.Exec(t.Context(), "CREATE ROLE "+role+" LOGIN BYPASSRLS PASSWORD 'ztg_dev_only'"); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := admin.Exec(t.Context(), "DROP ROLE "+role); err != nil {
			t.Error(err)
		}
	}()
	if _, err := Open(t.Context(), urlFor(t, role)); !errors.Is(err, ErrUnsafeRole) {
		t.Errorf("Open with BYPASSRLS = %v, want ErrUnsafeRole", err)
	}
}

// TestTenantIsolation gives two tenants a row in every table, then acts as one of them.
func TestTenantIsolation(t *testing.T) {
	s := openStore(t)
	a, _ := newTenant(t, s)
	b, _ := newTenant(t, s)
	admin := connectAs(t, testURL)
	for _, id := range []contracts.TenantID{a, b} {
		if err := pgx.BeginFunc(t.Context(), admin, func(tx pgx.Tx) error {
			for _, sql := range []string{
				`INSERT INTO users (tenant_id, id, email, role) VALUES ($1, $1, 'a@example.com', 'admin')`,
				`INSERT INTO sessions (tenant_id, token_sha256, user_id, expires_at) VALUES ($1, sha256(''), $1, now())`,
				`INSERT INTO login_attempts (tenant_id, email, tries, ends_at) VALUES ($1, 'a@example.com', 1, now())`,
				`INSERT INTO connectors (tenant_id, id, slug, kind, profile, base_url, secret_provider) VALUES ($1, $1, 'c', 'mcp', 'p', 'https://example.com', 'mock_sandbox')`,
				`INSERT INTO connector_profiles (tenant_id, name, source_yaml) VALUES ($1, 'p', '')`,
				`INSERT INTO policy_packs (tenant_id, id, name, source_yaml) VALUES ($1, $1, 'p', '')`,
				`INSERT INTO agents (tenant_id, id, slug, name, caller_mode) VALUES ($1, $1, 'a', 'a', 'autonomous')`,
				`INSERT INTO agent_tokens (tenant_id, id, agent_id, trigger, expires_at) VALUES ($1, $1, $1, 'cron', now())`,
				`INSERT INTO agent_pack_attachments (tenant_id, agent_id, pack_id) VALUES ($1, $1, $1)`,
				`INSERT INTO policy_versions (tenant_id, version, policy_sha256, payload, signature, kid) VALUES ($1, 1, repeat('0', 64), '', sha512(''), 'k')`,
				`INSERT INTO outbox_events (tenant_id, topic, payload, published_at) VALUES ($1, 'policy', '', now())`,
				`INSERT INTO hitl_tickets (tenant_id, id, agent_id, connector, tool_name, args_sha256, reservation_id, expires_at, event_id) VALUES ($1, $1, $1, 'c', 't', repeat('0', 64), $1, now(), $1)`,
				`INSERT INTO revocations (tenant_id, id, scope, version) VALUES ($1, $1, 'tenant', 1)`,
				`INSERT INTO quota_reservations (tenant_id, id, audit_id, agent_id, connector, tool_name, args_sha256, is_write, quotas, state, event_id) VALUES ($1, $1, $1, $1, 'c', 't', repeat('0', 64), true, '{}', 'RESERVED', $1)`,
				`INSERT INTO audit_logs (tenant_id, event_id, occurred_at, seq, prev_hash, row_hash, payload, row_sig, kid) VALUES ($1, $1, '2026-12-28', 1, sha256(''), sha256(''), '', sha512(''), 'k')`,
			} {
				if _, err := tx.Exec(t.Context(), sql, id); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}

	app := connectAs(t, urlFor(t, "ztg_app"))
	as := func(t *testing.T, setting string, fn func(tx pgx.Tx)) {
		t.Helper()
		tx, err := app.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(t.Context()) }()
		if setting != "" {
			if _, err := tx.Exec(t.Context(), "SELECT set_config('app.current_tenant_id', $1, true)", setting); err != nil {
				t.Fatal(err)
			}
		}
		fn(tx)
	}
	tables := queryStrings(t, admin, `SELECT relname::text FROM pg_class WHERE relnamespace = 'public'::regnamespace
		AND relkind IN ('r', 'p') AND NOT relispartition AND relname <> 'schema_migrations' ORDER BY relname`)
	if len(tables) < 18 {
		t.Fatalf("found only %d tables: %v", len(tables), tables)
	}
	for _, table := range tables {
		col := "tenant_id"
		if table == "tenants" {
			col = "id"
		}
		t.Run(table, func(t *testing.T) {
			var seeded int
			if err := admin.QueryRow(t.Context(), "SELECT count(DISTINCT "+col+") FROM "+table+" WHERE "+col+" IN ($1, $2)", a, b).Scan(&seeded); err != nil || seeded != 2 {
				t.Fatalf("seeded %d tenants, %v; add the new table to this test", seeded, err)
			}
			if table != "outbox_events" { // the app cannot read this one at all
				as(t, a.String(), func(tx pgx.Tx) {
					var mine, all int
					if err := tx.QueryRow(t.Context(), "SELECT count(*) FILTER (WHERE "+col+" = $1), count(*) FROM "+table, a).Scan(&mine, &all); err != nil || mine == 0 || mine != all {
						t.Errorf("tenant A sees %d rows, %d of them its own, %v", all, mine, err)
					}
				})
				// Run after another transaction set a tenant, as on a pooled connection.
				as(t, "", func(tx pgx.Tx) {
					var n int
					if err := tx.QueryRow(t.Context(), "SELECT count(*) FROM "+table).Scan(&n); err != nil || n != 0 {
						t.Errorf("without a tenant: %d rows, %v; want 0", n, err)
					}
				})
			}
			// Copy tenant B's own row back in as tenant A. Row-level security must refuse
			// it before any other constraint does.
			var row string
			if err := admin.QueryRow(t.Context(), "SELECT row_to_json(x)::text FROM "+table+" x WHERE "+col+" = $1 LIMIT 1", b).Scan(&row); err != nil {
				t.Fatal(err)
			}
			as(t, a.String(), func(tx pgx.Tx) {
				_, err := tx.Exec(t.Context(), "INSERT INTO "+table+" OVERRIDING SYSTEM VALUE SELECT * FROM json_populate_record(NULL::"+table+", $1::json)", row)
				wantCode(t, err, noPrivilege)
				if err != nil && !strings.Contains(err.Error(), "row-level security") {
					t.Errorf("insert as another tenant failed with %v, want a row-level security error", err)
				}
			})
		})
	}

	for _, sql := range []string{
		"UPDATE users SET role = 'viewer'", "DELETE FROM agent_pack_attachments", "UPDATE tenant_policy_state SET active_version = 9",
		"UPDATE revocations SET lifted_at = now()", "UPDATE audit_heads SET seq = 9", "UPDATE tenants SET status = 'suspended'",
	} {
		as(t, a.String(), func(tx pgx.Tx) {
			if tag, err := tx.Exec(t.Context(), sql); err != nil || tag.RowsAffected() != 1 {
				t.Errorf("%s touched %d rows, %v; want only tenant A's", sql, tag.RowsAffected(), err)
			}
		})
	}
	for _, sql := range []string{
		"UPDATE audit_logs SET payload = ''", "DELETE FROM audit_logs", "TRUNCATE audit_logs", "SELECT * FROM audit_logs_default",
		"UPDATE policy_versions SET payload = ''", "DELETE FROM policy_versions", "DELETE FROM quota_reservations", "DELETE FROM agent_tokens", "UPDATE agent_tokens SET expires_at = now()", "UPDATE sessions SET expires_at = now()", "SELECT * FROM outbox_events",
		"UPDATE tenants SET aws_external_id = gen_random_uuid()", "SELECT * FROM schema_migrations",
		"ALTER TABLE users DISABLE ROW LEVEL SECURITY", "CREATE TABLE x ()", "SET ROLE ztg_outbox_relay",
	} {
		as(t, a.String(), func(tx pgx.Tx) {
			_, err := tx.Exec(t.Context(), sql)
			t.Run(sql, func(t *testing.T) { wantCode(t, err, noPrivilege) })
		})
	}
}
