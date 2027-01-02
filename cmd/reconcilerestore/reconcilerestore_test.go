// SPDX-License-Identifier: Apache-2.0
package reconcilerestore

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"maps"
	neturl "net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/spf13/viper"

	"github.com/Work-Fort/Pylon/internal/config"
	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/forticon"
	"github.com/Work-Fort/Pylon/internal/infra/postgres"
	"github.com/Work-Fort/Pylon/internal/infra/postgres/postgrestest"
	"github.com/Work-Fort/Pylon/internal/infra/sqlite"
	"github.com/Work-Fort/Pylon/internal/picturetest"
)

const (
	oldPublic = "https://fort.old.example"
	newPublic = "https://fort.new.example"
	issuer    = "https://id.new.example"

	oldFlow, oldFlowProbe = oldPublic + "/flow", "http://workfort-flow:8080"
	oldHive, oldHiveProbe = oldPublic + "/hive", "http://workfort-hive:8080"
	newFlow, newFlowProbe = newPublic + "/flow", "http://flow:8080"
	newHive, newHiveProbe = newPublic + "/hive", "http://hive:8080"

	newServices = newFlow + "|" + newFlowProbe + "|/other|flow," + newHive + "|" + newHiveProbe + "||hive"
)

// fort is a seeded database with operators' content.
type fort struct {
	t      *testing.T
	env    map[string]string
	open   func() domain.Store
	db     *sql.DB
	sqlite bool
	ids    map[string]string // of services, by name
}

// onBoth runs test on SQLite and on PostgreSQL.
func onBoth(t *testing.T, test func(t *testing.T, f *fort)) {
	t.Run("sqlite", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "pylon.db")
		test(t, newFort(t, true, "PYLON_DB_PATH", path, "sqlite", path, func() (domain.Store, error) { return sqlite.Open(t.Context(), path) }))
	})
	t.Run("postgres", func(t *testing.T) {
		url := postgrestest.URL(t)
		u, err := neturl.Parse(url)
		if err != nil {
			t.Fatal(err)
		}
		q := u.Query()
		q.Set("default_query_exec_mode", "exec") // dump must not cache what SELECT * returns
		u.RawQuery = q.Encode()
		dsn := u.String()
		test(t, newFort(t, false, "PYLON_DATABASE_URL", url, "pgx", dsn, func() (domain.Store, error) { return postgres.Open(t.Context(), url) }))
	})
}

func newFort(t *testing.T, isSQLite bool, env, location, driver, dsn string, open func() (domain.Store, error)) *fort {
	t.Helper()
	f := &fort{t: t, sqlite: isSQLite, ids: map[string]string{}, env: map[string]string{
		env: location, "PYLON_SERVICES": newServices, "PYLON_PUBLIC_URL": newPublic, "PYLON_OIDC_ISSUER": issuer,
	}}
	f.open = func() domain.Store {
		t.Helper()
		s, err := open()
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	f.with(func(s domain.Store) {
		ctx := t.Context()
		_, err := s.Seed(ctx, domain.Seed{
			Services: []domain.ServiceRecord{
				{SeedKey: "flow", Name: "flow", URL: oldFlow, ProbeURL: oldFlowProbe, HealthPath: "/ui/health", Label: "Flow", Route: "/flow", Display: "nav", CommandsPath: "/commands"},
				{SeedKey: "hive", Name: "hive", URL: oldHive, ProbeURL: oldHiveProbe},
			},
			Settings: domain.Settings{FortName: "Fort", PollInterval: "10s", ProbeTimeout: "5s", PublicURL: oldPublic},
			Grants:   []domain.Grant{{PrincipalType: "group", Principal: "agent-operations", Role: "operator"}},
		})
		f.must(err)
		_, err = s.CreateService(ctx, domain.ServiceRecord{Name: "wiki", URL: oldPublic + "/wiki", ProbeURL: "http://workfort-wiki:8080", SeedKey: "claimed"})
		f.must(err)
		_, err = s.CreateGrant(ctx, domain.Grant{PrincipalType: "user", Principal: "alice", Role: "super_admin"})
		f.must(err)
		_, err = s.AddGroupMember(ctx, domain.GroupMember{Group: "ops", PrincipalType: "mtls", Principal: "ci"}, domain.RoleSuperAdmin)
		f.must(err)
		f.must(s.PutTheme(ctx, []byte(`{"theme":"void"}`)))
		images, hash, err := forticon.Normalize(picturetest.PNG(t, 48, 32))
		f.must(err)
		_, err = s.PutFortIcon(ctx, hash, "sub:1", images)
		f.must(err)
		_, err = s.CreateGrant(ctx, domain.Grant{PrincipalType: "mtls", Principal: "designer", Role: "fort_icon"})
		f.must(err)
		_, err = s.CreateGrant(ctx, domain.Grant{PrincipalType: "mtls", Principal: "renewer", Role: "certificate_renewal"})
		f.must(err)
		_, err = s.CreateGrant(ctx, domain.Grant{PrincipalType: "mtls", Principal: "notifier", Role: "maintenance_notice"})
		f.must(err)
		f.must(s.PutMaintenanceNotice(ctx, notice("live", 3, false), noticeTime))
		f.must(s.PutMaintenanceNotice(ctx, notice("gone", 7, true), noticeTime))
		f.must(s.DismissMaintenanceNotice(ctx, "oidc:https%3A%2F%2Fid.example:1", "ops", "live", 3, noticeTime))
		_, err = s.CreateCeremonyOrigin(ctx, domain.CeremonyOrigin{ID: "keys", Origin: "https://keys.example", RPID: "keys.example"})
		f.must(err)
		f.must(s.CreateNetworkPolicy(ctx, domain.NetworkPolicy{Name: "office"}))
		f.must(s.CreateEndpoint(ctx, domain.Endpoint{ID: "ep", Name: "ep", URL: "https://10.0.0.1:8443", Source: "operator", SourceRef: "ep"}))
		f.route(s, "forwarding", "git.example", `"access":{"mode":"ROUTE_ACCESS_MODE_OPEN","forward_authorization":true},`)
		f.route(s, "plain", "docs.example", "")
		services, err := s.ListServices(ctx)
		f.must(err)
		for _, svc := range services {
			f.ids[svc.Name] = svc.ID
		}
	})
	db, err := sql.Open(driver, dsn)
	f.must(err)
	t.Cleanup(func() { db.Close() })
	f.db = db
	return f
}

func (f *fort) must(err error) {
	f.t.Helper()
	if err != nil {
		f.t.Fatal(err)
	}
}

func (f *fort) with(use func(domain.Store)) {
	f.t.Helper()
	s := f.open()
	defer s.Close()
	use(s)
}

func (f *fort) route(s domain.Store, id, host, access string) {
	f.t.Helper()
	body := fmt.Sprintf(`{"id":%q,%s"listener":{"protocol":"ROUTE_PROTOCOL_HTTPS","port":443,"match":{"host":%q}},"upstream":{"service_endpoint":{"endpoint_id":"ep"}}}`, id, access, host)
	f.must(s.CreateRoute(f.t.Context(), domain.RouteRecord{ID: id, ProjectID: "p", Body: []byte(body)}, nil))
}

func (f *fort) service(name string) domain.ServiceRecord {
	f.t.Helper()
	var svc domain.ServiceRecord
	f.with(func(s domain.Store) {
		var err error
		svc, err = s.GetService(f.t.Context(), f.ids[name])
		f.must(err)
	})
	return svc
}

func (f *fort) update(name string, change func(*domain.ServiceRecord)) {
	f.t.Helper()
	svc := f.service(name)
	change(&svc)
	f.with(func(s domain.Store) {
		_, err := s.UpdateService(f.t.Context(), svc)
		f.must(err)
	})
}

func (f *fort) settings(change func(*domain.Settings)) domain.Settings {
	f.t.Helper()
	var out domain.Settings
	f.with(func(s domain.Store) {
		var err error
		out, err = s.GetSettings(f.t.Context())
		f.must(err)
		if change != nil {
			change(&out)
			f.must(s.PutSettings(f.t.Context(), out))
		}
	})
	return out
}

// legacy turns the schema into that of a Pylon without seed ownership
// and catalog sources.
func (f *fort) legacy() {
	f.t.Helper()
	for _, c := range []string{"services DROP COLUMN seed_key", "services DROP COLUMN seeded_url", "services DROP COLUMN seeded_probe_url", "settings DROP COLUMN seeded_public_url"} {
		_, err := f.db.Exec("ALTER TABLE " + c)
		f.must(err)
	}
	for _, table := range []string{"catalog_sources", "preview_targets", "preview_sessions", "certificate_renewal", "fort_icon", "fort_icon_images", "oidc_jwks_cache", "maintenance_notices", "maintenance_notice_dismissals"} {
		_, err := f.db.Exec("DROP TABLE " + table)
		f.must(err)
	}
	// It had no narrow roles, so no grants of them either.
	_, err := f.db.Exec("DELETE FROM policy_grants WHERE role IN ('fort_icon', 'certificate_renewal', 'maintenance_notice')")
	f.must(err)
	forget := "DELETE FROM schema_migrations WHERE version > 1"
	if f.sqlite {
		forget = "DELETE FROM meta WHERE key = 'catalog_sources_seeded_at'"
	}
	_, err = f.db.Exec(forget)
	f.must(err)
}

// dump returns the columns and rows of every table.
func (f *fort) dump() map[string]string {
	f.t.Helper()
	list := `SELECT tablename FROM pg_tables WHERE schemaname = 'public'`
	if f.sqlite {
		list = `SELECT name FROM sqlite_master WHERE type = 'table'`
	}
	query := func(q string) (columns []string, out [][]any) {
		rows, err := f.db.Query(q)
		f.must(err)
		defer rows.Close()
		columns, err = rows.Columns()
		f.must(err)
		for rows.Next() {
			row := make([]any, len(columns))
			into := make([]any, len(columns))
			for i := range row {
				into[i] = &row[i]
			}
			f.must(rows.Scan(into...))
			out = append(out, row)
		}
		f.must(rows.Err())
		return columns, out
	}
	_, tables := query(list)
	out := map[string]string{}
	for _, row := range tables {
		name := fmt.Sprintf("%s", row[0])
		columns, content := query("SELECT * FROM " + name)
		lines := make([]string, len(content))
		for i, r := range content {
			lines[i] = fmt.Sprintf("%v", r)
		}
		slices.Sort(lines)
		out[name] = fmt.Sprint(columns, "\n", strings.Join(lines, "\n"))
	}
	if len(out) < 10 {
		f.t.Fatalf("only %d tables", len(out))
	}
	return out
}

// run runs the command with only the environment of f and args.
func (f *fort) run(args ...string) (string, error) {
	f.t.Helper()
	for _, kv := range os.Environ() {
		if name, _, _ := strings.Cut(kv, "="); strings.HasPrefix(name, config.EnvPrefix+"_") && name != postgrestest.Env {
			f.t.Setenv(name, "") // viper ignores empty variables
		}
	}
	for name, value := range f.env {
		f.t.Setenv(name, value)
	}
	viper.Reset()
	f.t.Cleanup(viper.Reset)
	config.InitViper()
	var out bytes.Buffer
	cmd := NewCmd()
	cmd.SetOut(&out)
	cmd.SetErr(io.Discard)
	cmd.SilenceErrors, cmd.SilenceUsage = true, true
	cmd.SetArgs(args)
	err := cmd.ExecuteContext(f.t.Context())
	return out.String(), err
}

// succeeds runs the command, which must print want.
func (f *fort) succeeds(want string, args ...string) string {
	f.t.Helper()
	out, err := f.run(args...)
	if err != nil || !strings.Contains(out, want) {
		f.t.Fatalf("%v, want %q in:\n%s", err, want, out)
	}
	return out
}

// refused runs the command, which must fail with all of want in its output or
// error and leave every table as it was.
func (f *fort) refused(args []string, want ...string) {
	f.t.Helper()
	before := f.dump()
	out, err := f.run(args...)
	if err == nil {
		f.t.Fatalf("succeeded, want %q:\n%s", want, out)
	}
	for _, w := range want {
		if !strings.Contains(out+err.Error(), w) {
			f.t.Errorf("no %q in %q and:\n%s", w, err, out)
		}
	}
	f.unchanged(before)
}

func (f *fort) unchanged(before map[string]string, except ...string) {
	f.t.Helper()
	after := f.dump()
	if len(after) != len(before) {
		f.t.Errorf("tables %v, were %v", slices.Collect(maps.Keys(after)), slices.Collect(maps.Keys(before)))
	}
	for table, content := range before {
		if after[table] != content && !slices.Contains(except, table) {
			f.t.Errorf("table %s changed from\n%s\nto\n%s", table, content, after[table])
		}
	}
}

func TestMovesOnlyWhatWasSeeded(t *testing.T) {
	onBoth(t, func(t *testing.T, f *fort) {
		flow, hive, wiki, settings, before := f.service("flow"), f.service("hive"), f.service("wiki"), f.settings(nil), f.dump()
		if wiki.SeedKey != "" || wiki.SeededURL != "" {
			t.Fatalf("an operator's service claims to be seeded: %+v", wiki)
		}

		out := f.succeeds("Dry run", "--dry-run")
		for _, want := range []string{oldFlow, newFlow, oldHiveProbe, newHiveProbe, oldPublic, newPublic} {
			if !strings.Contains(out, want) {
				t.Errorf("the preview doesn't say %q:\n%s", want, out)
			}
		}
		f.unchanged(before)

		f.succeeds("Done.")
		f.unchanged(before, "services", "settings")
		flow.URL, flow.ProbeURL, flow.SeededURL, flow.SeededProbeURL = newFlow, newFlowProbe, newFlow, newFlowProbe
		hive.URL, hive.ProbeURL, hive.SeededURL, hive.SeededProbeURL = newHive, newHiveProbe, newHive, newHiveProbe
		for _, want := range []domain.ServiceRecord{flow, hive, wiki} {
			got := f.service(want.Name)
			if want.Name != "wiki" {
				if !got.UpdatedAt.After(want.UpdatedAt) {
					t.Errorf("%s: updated_at stayed %v", want.Name, got.UpdatedAt)
				}
				want.UpdatedAt = got.UpdatedAt
			}
			if got != want {
				t.Errorf("service = %+v, want %+v", got, want)
			}
		}
		settings.PublicURL = newPublic
		if got := f.settings(nil); fmt.Sprint(got) != fmt.Sprint(settings) {
			t.Errorf("settings = %+v, want %+v", got, settings)
		}

		// Again, it changes nothing at all.
		before = f.dump()
		f.succeeds("Nothing to change.")
		f.unchanged(before)

		// The addresses it wrote are the ones that the next restore compares with.
		third := strings.ReplaceAll(newServices, newPublic, "https://fort.third.example")
		f.succeeds("Done.", "--services", third, "--public-url=https://fort.third.example")
		if got := f.service("flow").URL; got != "https://fort.third.example/flow" {
			t.Errorf("after the next restore: %s", got)
		}
	})
}

// The fort icon of the restored database is the same after the command, in every size.
func TestKeepsTheFortIcon(t *testing.T) {
	onBoth(t, func(t *testing.T, f *fort) {
		images, hash, err := forticon.Normalize(picturetest.PNG(t, 48, 32))
		f.must(err)
		f.succeeds("Done.")
		f.with(func(s domain.Store) {
			if icon, err := s.GetFortIcon(t.Context()); err != nil || icon.SHA256 != hash || icon.UpdatedBy != "sub:1" || icon.UpdatedAt.IsZero() {
				t.Errorf("icon = %+v, %v", icon, err)
			}
			for _, size := range domain.FortIconSizes() {
				if png, of, err := s.GetFortIconImage(t.Context(), size); err != nil || of != hash || !bytes.Equal(png, images[size]) {
					t.Errorf("size %d: %d bytes of %s, %v", size, len(png), of, err)
				}
			}
			grants, err := s.ListGrants(t.Context())
			f.must(err)
			for principal, role := range map[string]string{"designer": "fort_icon", "renewer": "certificate_renewal", "notifier": "maintenance_notice"} {
				if !slices.ContainsFunc(grants, func(g domain.Grant) bool {
					return g.PrincipalType == "mtls" && g.Principal == principal && g.Role == role
				}) {
					t.Errorf("no grant of %s in %+v", role, grants)
				}
			}
		})
	})
}

var noticeTime = time.Date(2027, 1, 2, 9, 0, 0, 0, time.UTC)

func notice(id string, revision uint64, revoke bool) domain.MaintenanceNoticeChange {
	c := domain.MaintenanceNoticeChange{Revoked: revoke, PayloadSHA256: fmt.Sprint(id, revision)}
	c.ID, c.Issuer, c.Revision = id, "ops", revision
	if !revoke {
		c.Kind, c.Severity, c.Title, c.Body = "kind", "severity", "Title", "Body"
		c.PublishedAt, c.ExpiresAt = noticeTime, noticeTime.Add(time.Hour)
	}
	return c
}

// After a restore, a signed notice from before it still can't come back, and who
// dismissed one doesn't see it again.
func TestKeepsMaintenanceNotices(t *testing.T) {
	onBoth(t, func(t *testing.T, f *fort) {
		f.succeeds("Done.")
		f.with(func(s domain.Store) {
			for reader, want := range map[string]int{"oidc:https%3A%2F%2Fid.example:1": 0, "oidc:https%3A%2F%2Fother.example:1": 1} {
				if list, _, err := s.ListMaintenanceNotices(t.Context(), reader, noticeTime); err != nil || len(list) != want {
					t.Errorf("%s sees %+v, %v; want %d", reader, list, err, want)
				}
			}
			for id, revision := range map[string]uint64{"live": 2, "gone": 6} {
				if err := s.PutMaintenanceNotice(t.Context(), notice(id, revision, false), noticeTime); !errors.Is(err, domain.ErrNoticeRevision) {
					t.Errorf("replay of %s: %v, want ErrNoticeRevision", id, err)
				}
			}
		})
	})
}

func TestConflictsWriteNothing(t *testing.T) {
	onBoth(t, func(t *testing.T, f *fort) {
		// Each step is undone before the next one.
		f.update("hive", func(s *domain.ServiceRecord) { s.URL = "https://hive.operator.example" })
		f.refused(nil, "conflicts: nothing was written", `"hive"`, "https://hive.operator.example", oldHive, newHive)
		f.refused([]string{"--dry-run"}, "conflict: ", `"hive"`)
		f.update("hive", func(s *domain.ServiceRecord) { s.URL, s.ProbeURL = oldHive, "http://operator:1" })
		f.refused(nil, `"hive"`, "http://operator:1")
		f.update("hive", func(s *domain.ServiceRecord) { s.ProbeURL = oldHiveProbe })

		f.settings(func(s *domain.Settings) { s.PublicURL = "https://operator.example" })
		f.refused(nil, "public_url is", "https://operator.example", oldPublic)
		f.refused([]string{"--old-public-url", oldPublic}, "--old-public-url says")
		f.settings(func(s *domain.Settings) { s.PublicURL = "" })
		f.refused(nil, `public_url is ""`)
		f.settings(func(s *domain.Settings) { s.PublicURL = oldPublic })

		// A name proves nothing.
		wiki := newPublic + "/wiki|http://wiki:8080||wiki"
		f.refused([]string{"--services", newServices + "," + wiki}, `"wiki"`, "has that name", "--map")

		// Hosts that belong to something else.
		with := func(old, new string) []string {
			return []string{"--services", strings.Replace(newServices, old, new, 1)}
		}
		f.refused(with(newHive, "https://keys.example/hive"), "service "+f.ids["hive"], "ceremony origin")
		f.refused(with(newHiveProbe, "https://keys.example:8443"), "ceremony origin")
		f.refused([]string{"--public-url=https://keys.example"}, "public_url: ", "ceremony origin")
		f.refused([]string{"--oidc-issuer=https://KEYS.example/realm"}, "the OIDC issuer: ", "ceremony origin")
		f.refused(with(newHive, "https://git.example"), "forwards the Authorization header")
		f.refused([]string{"--public-url=https://git.example"}, "forwards the Authorization header")
		f.refused([]string{"--oidc-issuer=https://git.example"}, "the OIDC issuer: ", "forwards the Authorization header")
		f.refused([]string{"--public-url=https://docs.example"}, "Enabled routes are on the address", "plain")
		f.refused(with(newHive, oldPublic+"/wiki"), "would both have the url")

		f.settings(func(s *domain.Settings) { s.AppDomain = "apps.example" })
		f.refused(with(newHive, "https://hive.apps.example"), `app_domain "apps.example"`)
		f.refused([]string{"--public-url=https://apps.example"}, `app_domain "apps.example"`)
		f.refused([]string{"--oidc-issuer=https://id.apps.example"}, `app_domain "apps.example"`)

		f.succeeds("Done.") // so nothing above was refused for another reason
		f.refused([]string{"--oidc-issuer=https://keys.example"}, "the OIDC issuer: ")
	})
}

func TestStartupServicesThatDontMatch(t *testing.T) {
	onBoth(t, func(t *testing.T, f *fort) {
		extra := ",https://new.example/extra|||extra"
		f.succeeds(`"extra" is not in the catalog, and is not added`, "--services", newServices+extra)
		f.with(func(s domain.Store) {
			f.must(s.DeleteService(t.Context(), f.ids["hive"]))
		})
		f.succeeds(`"hive" is not in the catalog`)
		out := f.succeeds("Nothing to change.", "--services", "https://new.example/extra|||extra")
		if !strings.Contains(out, `was seeded from "flow", which is not one of the given services`) {
			t.Errorf("no note about flow:\n%s", out)
		}
	})
}

func TestRenamedServiceIsStillFound(t *testing.T) {
	onBoth(t, func(t *testing.T, f *fort) {
		f.update("flow", func(s *domain.ServiceRecord) { s.Name, s.Label = "workflows", "Mine" })
		f.succeeds("Done.")
		if got := f.service("flow"); got.URL != newFlow || got.Name != "workflows" || got.Label != "Mine" {
			t.Errorf("flow = %+v", got)
		}
	})
}

func TestAmbiguousSeedKey(t *testing.T) {
	onBoth(t, func(t *testing.T, f *fort) {
		_, err := f.db.Exec("UPDATE services SET seed_key = 'flow' WHERE name = 'hive'")
		f.must(err)
		f.refused(nil, "ambiguous")
	})
}

func TestServiceSeededWithoutKey(t *testing.T) {
	onBoth(t, func(t *testing.T, f *fort) {
		_, err := f.db.Exec("UPDATE services SET seed_key = '', name = '' WHERE name = 'hive'")
		f.must(err)
		f.refused(nil, `"hive"`, "doesn't say which service", "of unknown origin: "+f.ids["hive"])
		f.succeeds("Done.", "--map", "hive="+f.ids["hive"]+"|"+oldHive+"|"+oldHiveProbe)
	})
}

func TestDatabaseWithoutOwnership(t *testing.T) {
	onBoth(t, func(t *testing.T, f *fort) {
		f.legacy()
		flow := "--map=flow=" + f.ids["flow"] + "|" + oldFlow + "|" + oldFlowProbe
		hive := "--map=hive=" + f.ids["hive"] + "|" + oldHive + "|" + oldHiveProbe
		old := "--old-public-url=" + oldPublic

		// Refusals and dry runs leave the old schema too, which dump shows.
		f.refused(nil, `"flow"`, `"hive"`, "public_url is", "--old-public-url", f.ids["wiki"])
		f.refused([]string{flow, old}, `"hive"`)
		f.refused([]string{flow, hive}, "pass --old-public-url")
		f.refused([]string{flow, hive, "--old-public-url=https://guess.example"}, "says")
		f.refused([]string{flow, old, "--map=hive=svc_missing|" + oldHive}, "doesn't exist")
		f.refused([]string{flow, old, "--map=hive=" + f.ids["hive"] + "|" + oldHive}, "--map says")
		before := f.dump()
		f.succeeds("Dry run", flow, hive, old, "--dry-run")
		f.unchanged(before)

		origins := f.dump()["ceremony_origins"]
		f.succeeds("Done.", flow, hive, old)
		if got := f.service("flow"); got.URL != newFlow || got.ProbeURL != newFlowProbe || got.SeedKey != "flow" || got.HealthPath != "/ui/health" {
			t.Errorf("flow = %+v", got)
		}
		if got := f.service("wiki"); got.URL != oldPublic+"/wiki" || got.SeedKey != "" {
			t.Errorf("wiki = %+v", got)
		}
		if f.settings(nil).PublicURL != newPublic || f.dump()["ceremony_origins"] != origins {
			t.Error("wrong public_url or ceremony origins")
		}
		// Now the database says where they came from.
		before = f.dump()
		f.succeeds("Nothing to change.", flow, hive, old)
		f.succeeds("Nothing to change.")
		f.unchanged(before)
		f.refused([]string{"--map=hive=" + f.ids["wiki"] + "|" + oldHive}, "was seeded from it")
	})
}

func TestBadInputIsRefusedFirst(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.db")
	for name, tc := range map[string]struct {
		services string
		args     []string
		want     string
	}{
		"no services":           {"", nil, "no services"},
		"emptied services":      {newServices, []string{"--services="}, "no services"},
		"no url":                {"|http://flow:8080||flow", nil, "entry 1 has no url"},
		"no name":               {"https://a.example|http://a", nil, "neither a name nor a seed key"},
		"too many fields":       {"https://a.example||||k|x", nil, "more than 5 fields"},
		"bad url":               {"a.example|||a", nil, "url must be an absolute"},
		"bad probe url":         {"https://a.example|ftp://a||a", nil, "probe_url must be an absolute"},
		"credentials":           {"https://u:s3cr3t@a.example|||a", nil, "must not contain credentials"},
		"same name":             {"https://a.example|||a,https://b.example|||a", nil, "listed twice"},
		"same url":              {"https://a.example|||a,https://a.example|||b", nil, "url of another service"},
		"public url":            {newServices, []string{"--public-url=http://fort.example"}, "public_url must be"},
		"issuer":                {newServices, []string{"--oidc-issuer=id.example"}, "the OIDC issuer must be"},
		"map":                   {newServices, []string{"--map=flow"}, "--map: must be"},
		"map of nothing":        {newServices, []string{"--map=x=svc_1|https://a.example"}, "not one of the given services"},
		"map twice":             {newServices, []string{"--map=flow=svc_1|https://a.example", "--map=hive=svc_1|https://a.example"}, "mapped twice"},
		"old without new":       {newServices, []string{"--old-public-url=https://a.example"}, "needs a new public URL"},
		"argument":              {newServices, []string{"x"}, "unknown command"},
		"two databases":         {newServices, []string{"--database-url=postgres://a/b"}, "choose one database"},
		"nothing but no db":     {newServices, nil, "no such file"},
		"seed key, but no file": {"https://a.example||||key", nil, "no such file"},
	} {
		t.Run(name, func(t *testing.T) {
			f := &fort{t: t, env: map[string]string{"PYLON_SERVICES": tc.services}}
			_, err := f.run(append([]string{"--db=" + path}, tc.args...)...)
			if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "s3cr3t") {
				t.Errorf("%v, want %q", err, tc.want)
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Errorf("made the database (stat error %v)", err)
			}
		})
	}
}

// The flag of one database beats the environment of the other.
func TestDatabaseFlagBeatsEnvironment(t *testing.T) {
	f := &fort{t: t, env: map[string]string{"PYLON_SERVICES": newServices, "PYLON_DATABASE_URL": "postgres://u:s3cr3t@127.0.0.1:1/x"}}
	if _, err := f.run("--db-path=" + filepath.Join(t.TempDir(), "missing.db")); err == nil || !strings.Contains(err.Error(), "no such file") {
		t.Errorf("%v, want the missing file", err)
	}
	if _, err := f.run(); err == nil || !strings.Contains(err.Error(), "connect to PostgreSQL") || strings.Contains(err.Error(), "s3cr3t") {
		t.Errorf("%v, want no connection and no password", err)
	}
}

func TestNeverSeeded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pylon.db")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	f := &fort{t: t, env: map[string]string{"PYLON_SERVICES": newServices, "PYLON_DB_PATH": path}}
	if _, err := f.run(); err == nil || !strings.Contains(err.Error(), "never seeded") {
		t.Errorf("%v", err)
	}
	if b, err := os.ReadFile(path); err != nil || len(b) != 0 {
		t.Errorf("wrote %d bytes, %v", len(b), err)
	}
}
