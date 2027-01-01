// SPDX-License-Identifier: Apache-2.0
package assembly

import (
	"bytes"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/sqlite"
	"github.com/Work-Fort/Pylon/internal/startup"
)

// The flags of the app domain, as the daemon names them.
const originFlag, deprecatedOriginFlag = "app-origin-domain", "games-domain"

// settingsStart reads, seeds and imports as a daemon start does. It returns the
// stored settings and the log.
func settingsStart(t *testing.T, path string, services []startup.ServiceConfig, opts Options) (domain.Settings, string) {
	t.Helper()
	var buf bytes.Buffer
	old := log.Default()
	log.SetDefault(log.New(&buf))
	defer log.SetDefault(old)

	store, err := sqlite.Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	opts.PollInterval, opts.ProbeTimeout = "10s", "5s"
	s, err := readSettings(t.Context(), store, opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := seedStore(t.Context(), store, services, opts); err != nil {
		t.Fatal(err)
	}
	if err := importSettings(t.Context(), store, s, opts); err != nil {
		t.Fatal(err)
	}
	warnNoPublicURL(s.Settings, opts)
	got, err := store.GetSettings(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if want := s.Settings; got.FortName != want.FortName || got.AppDomain != want.AppDomain ||
		strings.Join(got.RoutePrivateAddresses, ",") != strings.Join(want.RoutePrivateAddresses, ",") {
		t.Errorf("started with %+v, stored %+v", want, got)
	}
	return got, buf.String()
}

func TestSettingFlagsAreImportedOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pylon.db")
	settings := func(name, domainName string, addresses ...string) domain.Settings {
		return domain.Settings{
			FortName: name, AppDomain: domainName, RoutePrivateAddresses: append([]string{}, addresses...),
			PollInterval: "10s", ProbeTimeout: "5s", PublicURL: "https://pylon.fort.example",
		}
	}
	put := func(s domain.Settings, set ...domain.SettingName) {
		t.Helper()
		store, err := sqlite.Open(t.Context(), path)
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		if err := store.PutSettings(t.Context(), s, set...); err != nil {
			t.Fatal(err)
		}
	}
	settingsStart(t, path, nil, Options{})
	put(settings("", ""))
	check := func(step string, opts Options, want domain.Settings, warnings ...string) {
		t.Helper()
		got, logged := settingsStart(t, path, nil, opts)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: settings = %+v, want %+v", step, got, want)
		}
		checkDeprecations(t, logged, len(warnings))
		for _, w := range warnings {
			flag, state, _ := strings.Cut(w, " ")
			found := false
			for line := range strings.Lines(logged) {
				found = found || strings.Contains(line, "--"+flag+" is deprecated"+state) && strings.Contains(line, "/api/admin/settings")
			}
			if !found {
				t.Errorf("%s: no warning %q in: %s", step, w, logged)
			}
		}
	}

	check("no flags", Options{}, settings("", ""))
	// The database is seeded, but these were never set.
	check("first flags", Options{FortName: "one", RouteAddrs: "10.0.0.1, 10.0.0.2"}, settings("one", "", "10.0.0.1", "10.0.0.2"),
		"fort-name : imported", "route-private-addrs : imported")
	all := Options{FortName: "two", RouteAddrs: "10.0.0.9", AppOriginDomain: "apps.example", AppOriginFlag: deprecatedOriginFlag}
	check("one new flag", all, settings("one", "apps.example", "10.0.0.1", "10.0.0.2"),
		"fort-name  and ignored", "route-private-addrs  and ignored", "games-domain : imported")

	// A setting that was cleared through the API stays empty.
	put(settings("", ""), domain.SettingFortName, domain.SettingRoutePrivateAddresses, domain.SettingAppDomain)
	check("cleared", all, settings("", ""),
		"fort-name  and ignored", "route-private-addrs  and ignored", "games-domain  and ignored")
	check("flags gone", Options{}, settings("", ""))
}

// Without public_url, the app domain of a flag waits, and each start warns.
func TestAppDomainFlagNeedsPublicURL(t *testing.T) {
	const unknown, held = "can't protect its own address", "--app-origin-domain is deprecated and not imported"
	path := filepath.Join(t.TempDir(), "pylon.db")
	flag := Options{AppOriginDomain: "apps.example", AppOriginFlag: originFlag}
	for range 2 {
		if got, logged := settingsStart(t, path, nil, flag); got.AppDomain != "" || !strings.Contains(logged, held) || !strings.Contains(logged, unknown) {
			t.Fatalf("without public_url: %+v, log %s", got, logged)
		}
	}
	store, err := sqlite.Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.PutSettings(t.Context(), domain.Settings{PollInterval: "10s", ProbeTimeout: "5s", PublicURL: "https://fort.example"}); err != nil {
		t.Fatal(err)
	}
	store.Close()
	if got, logged := settingsStart(t, path, nil, flag); got.AppDomain != "apps.example" || strings.Contains(logged, held) || strings.Contains(logged, unknown) {
		t.Errorf("with public_url: %+v, log %s", got, logged)
	}

	// The user of a local install is the only one there is.
	flag.LocalAuth = true
	if got, logged := settingsStart(t, filepath.Join(t.TempDir(), "pylon.db"), nil, flag); got.AppDomain != "apps.example" || strings.Contains(logged, held) || strings.Contains(logged, unknown) {
		t.Errorf("local install: %+v, log %s", got, logged)
	}
}

// Only the first start takes --public-url.
func TestPublicURLIsSeededOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pylon.db")
	store, err := sqlite.Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := readSettings(t.Context(), store, Options{PublicURL: "http://fort.example"}); err == nil || !strings.Contains(err.Error(), "--public-url: public_url must be") {
		t.Errorf("not an https origin: %v", err)
	}
	store.Close()
	flags := Options{PublicURL: " https://fort.example ", AppOriginDomain: "apps.example", AppOriginFlag: originFlag}
	for range 2 {
		if got, logged := settingsStart(t, path, nil, flags); got.PublicURL != "https://fort.example" || got.AppDomain != "apps.example" || strings.Contains(logged, "public_url is empty") {
			t.Errorf("settings = %+v, log %s", got, logged)
		}
		flags.PublicURL = "http://ignored.example"
	}
}

func TestStartupServicesIgnoredWithWarning(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pylon.db")
	services := []startup.ServiceConfig{{URL: "https://wiki.fort.example"}}
	for step, want := range []int{0, 1} {
		if _, logged := settingsStart(t, path, services, Options{}); strings.Count(logged, "PYLON_SERVICES") != want {
			t.Errorf("start %d: want %d warnings about services: %s", step, want, logged)
		}
	}
	if _, logged := settingsStart(t, path, nil, Options{}); strings.Contains(logged, "PYLON_SERVICES") {
		t.Errorf("warned without startup services: %s", logged)
	}
}

func TestStartAppDomain(t *testing.T) {
	store, err := sqlite.Open(t.Context(), filepath.Join(t.TempDir(), "pylon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	services := []startup.ServiceConfig{{URL: "https://wiki.fort.example"}}
	combine := Options{CombineURL: "https://combine.fort.example"}
	flag := map[domain.SettingName]string{domain.SettingAppDomain: originFlag}
	for name, tc := range map[string]struct {
		domain  string
		public  string
		seeded  bool
		imports map[domain.SettingName]string
		opts    Options
		want    string
		err     string
	}{
		"none":                           {},
		"flag":                           {domain: "apps.example", imports: flag, opts: combine, want: "apps.example"},
		"flag near a service":            {domain: "apps.fort.example", imports: flag, opts: combine, err: "same site"},
		"flag near an ignored service":   {domain: "apps.fort.example", seeded: true, imports: flag, opts: combine, want: "apps.fort.example"},
		"flag without Combine":           {domain: "apps.example", imports: flag, err: "needs an access check"},
		"stored":                         {domain: "apps.example", seeded: true, opts: combine, want: "apps.example"},
		"stored, near the issuer":        {domain: "apps.login.example", seeded: true, opts: combine},
		"flag near Pylon":                {domain: "apps.pylon.example", public: "https://fort.pylon.example", imports: flag, opts: combine, err: "same site"},
		"stored, without Combine":        {domain: "apps.example", seeded: true},
		"stored, with apps on localhost": {domain: "apps.example", seeded: true, opts: Options{LocalAppPort: 17000}},
	} {
		s := startSettings{Settings: domain.Settings{AppDomain: tc.domain, PublicURL: tc.public}, seeded: tc.seeded, imports: tc.imports}
		got, err := startAppDomain(t.Context(), store, services, s, tc.opts, "https://id.login.example")
		if got != tc.want || (err == nil) != (tc.err == "") || (err != nil && !strings.Contains(err.Error(), tc.err)) {
			t.Errorf("%s: %q, %v; want %q, %q", name, got, err, tc.want, tc.err)
		}
	}
}
