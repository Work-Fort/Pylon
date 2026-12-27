// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/sqlite"
)

// Startup options can't take the host of a registered ceremony origin either.
func TestStartKeepsCeremonyHostsFree(t *testing.T) {
	store, err := sqlite.Open(t.Context(), filepath.Join(t.TempDir(), "pylon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := checkCeremonyOrigins(t.Context(), store, "https://keys.example", "http://127.0.0.1:16199", "localhost"); err != nil {
		t.Errorf("without ceremony origins: %v", err)
	}
	for id, host := range map[string]string{"keys": "keys.example", "local": "keys.localhost"} {
		if _, err := store.CreateCeremonyOrigin(t.Context(), domain.CeremonyOrigin{ID: id, Origin: "https://" + host, RPID: host}); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct{ issuer, shell, apps, want string }{
		{"https://id.example", "", "", ""},
		{"http://127.0.0.1:18000", "http://127.0.0.1:16199", "", ""},
		{"https://keys.example:8443/realms/fort", "", "", "issuer"},
		{"https://id.example", "https://keys.example:1", "", "app shell"},
		{"https://id.example", "", "localhost", "--local-app-port"},
	} {
		err := checkCeremonyOrigins(t.Context(), store, tc.issuer, tc.shell, tc.apps)
		if (err == nil) != (tc.want == "") || (err != nil && !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%+v: %v", tc, err)
		}
	}

	opts := runOptions{combineURL: "https://combine.fort.example"}
	s := startSettings{Settings: domain.Settings{AppDomain: "apps.keys.example"}, seeded: true,
		imports: map[domain.SettingName]string{domain.SettingAppDomain: originFlag}}
	if _, err := startAppDomain(t.Context(), store, nil, s, opts, "https://id.login.example"); err == nil || !strings.Contains(err.Error(), "ceremony origin") {
		t.Errorf("app domain of a flag: %v", err)
	}
}
