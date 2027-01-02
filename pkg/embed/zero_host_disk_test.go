// SPDX-License-Identifier: Apache-2.0
package embed_test

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/postgres/postgrestest"
	"github.com/Work-Fort/Pylon/internal/noticetest"
	"github.com/Work-Fort/Pylon/internal/picturetest"
	"github.com/Work-Fort/Pylon/internal/renewaltest"
	"github.com/Work-Fort/Pylon/pkg/embed"
)

// unwritable makes every default place for files, and the working directory, a
// directory that takes none. At the end of the test it must still be empty, which
// also catches root, whom the mode doesn't stop.
func unwritable(t *testing.T) string {
	t.Helper()
	dir := t.TempDir() // before TMPDIR changes
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) > 0 {
			t.Errorf("files on the disk of the host: %v (error %v)", entries, err)
		}
	})
	for _, name := range []string{"HOME", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME", "XDG_RUNTIME_DIR", "TMPDIR"} {
		t.Setenv(name, dir)
	}
	t.Chdir(dir)
	if os.Geteuid() != 0 {
		if f, err := os.CreateTemp("", "probe"); err == nil {
			f.Close()
			os.Remove(f.Name()) //nolint:errcheck // the test fails anyway
			t.Fatal("the directory for temporary files is writable")
		}
	}
	return dir
}

// With PostgreSQL, as in WorkFort Cloud, Pylon writes nothing to the disk of its
// host: all state is in the database. The full run needs a PostgreSQL server
// (mise run test-postgres); the rest always runs.
func TestCloudModeZeroHostDisk(t *testing.T) {
	t.Run("only known code can write files", testFileWriters)

	t.Run("cache file is refused", func(t *testing.T) {
		f := newFort(t, "alpha")
		dir := unwritable(t)
		cfg := f.config()
		// Nothing listens on port 1: the check must come before the connection.
		cfg.DBPath, cfg.DatabaseURL = "", "postgres://u:s3cr3t@127.0.0.1:1/pylon?sslmode=disable"
		cfg.JWKSCacheFile = filepath.Join(dir, "jwks.json")
		_, err := embed.Start(t.Context(), cfg)
		if err == nil || !strings.Contains(err.Error(), "JWKSCacheFile cannot be combined with DatabaseURL") {
			t.Errorf("Start with a cache file: %v", err)
		}

		cfg.JWKSCacheFile = ""
		if _, err := embed.Start(t.Context(), cfg); err == nil || !strings.Contains(err.Error(), "connect to PostgreSQL") {
			t.Errorf("Start without a server: %v", err)
		}
	})

	t.Run("PostgreSQL", func(t *testing.T) {
		f := newFort(t, "alpha")
		cfg := f.config()
		cfg.DBPath, cfg.DatabaseURL = "", postgrestest.URL(t)
		cfg.PublicURL = "https://fort.example"
		signer := noticetest.NewSigner(t, "k1", "example-operations")
		cfg.MaintenanceNoticeFortID = noticetest.FortID
		cfg.MaintenanceNoticeKeys = []embed.MaintenanceNoticeKey{embed.MaintenanceNoticeKey(signer.MaintenanceNoticeKey)}
		mtls, pair, pool := selfSigned(t)
		cfg.MTLS, cfg.MaintenanceNoticeSenders = mtls, []string{"mtls:flow"}
		client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{pair}}}}
		empty := cfg
		empty.DatabaseURL = postgrestest.URL(t)
		unwritable(t)

		m := start(t, cfg)
		useEverything(t, f, m)
		useNotices(t, f, m, signer, 1)
		usePinnedSender(t, f, m, client, signer, 1)
		closeModule(t, m)

		f.idp.Close()
		if _, err := embed.Start(t.Context(), empty); err == nil || !strings.Contains(err.Error(), "initial JWKS fetch failed") {
			t.Errorf("Start with neither the issuer nor its keys: %v", err)
		}
		m = start(t, cfg)
		useEverything(t, f, m)
		useNotices(t, f, m, signer, 3)
		usePinnedSender(t, f, m, client, signer, 3)
		closeModule(t, m) // before its database is dropped
	})
}

// useEverything calls the API as root, leaving the state as it was.
func useEverything(t *testing.T, f fort, m *embed.Module) {
	t.Helper()
	h, root := m.Handler(), f.token(t, "root")
	do := func(method, path, body string, want int) string {
		t.Helper()
		return call(t, h, root, method, path, body, want)
	}
	wantIn(t, call(t, h, "", "GET", "/api/discovery", "", 200), f.issuer)
	call(t, h, "", "GET", "/api/services", "", 401)
	do("GET", "/api/services", "", 200)

	do("PUT", "/api/admin/theme", `{"accent":"teal"}`, 200)
	wantIn(t, do("GET", "/api/admin/theme", "", 200), "teal")
	do("DELETE", "/api/admin/theme", "", 204)

	do("PUT", "/api/fort-icon", string(picturetest.PNG(t, 1024, 768)), 200)
	for _, size := range domain.FortIconSizes() {
		wantIn(t, do("GET", "/api/fort-icon?size="+strconv.Itoa(size), "", 200), "PNG")
	}
	do("DELETE", "/api/fort-icon", "", 204)

	do("PUT", "/api/admin/certificate-renewal", renewaltest.JSON(t, renewaltest.Descriptor(t)), 200)
	wantIn(t, do("GET", "/api/admin/certificate-renewal", "", 200), "fort-ca")
	do("DELETE", "/api/admin/certificate-renewal", "", 204)

	do("PATCH", "/api/admin/settings", `{"fort_name":"Renamed"}`, 200)
	wantIn(t, do("GET", "/api/admin/settings", "", 200), "Renamed")

	created := func(path, body string) string {
		t.Helper()
		var record struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal([]byte(do("POST", path, body, 201)), &record); err != nil || record.ID == "" {
			t.Fatalf("POST %s: no ID (error %v)", path, err)
		}
		return path + "/" + record.ID
	}
	service := created("/api/admin/services", `{"name":"wiki","url":"https://wiki.example"}`)
	wantIn(t, do("GET", "/api/admin/services", "", 200), "https://wiki.example")
	do("DELETE", service, "", 204)
	grant := created("/api/admin/policy/grants", `{"principal_type":"user","principal":"oli","role":"operator"}`)
	wantIn(t, do("GET", "/api/admin/policy/grants", "", 200), "oli")
	do("DELETE", grant, "", 204)
}

// useNotices publishes a maintenance notice with this revision, and reads,
// dismisses and revokes it.
func useNotices(t *testing.T, f fort, m *embed.Module, s noticetest.Signer, revision uint64) {
	t.Helper()
	h, root, ann := m.Handler(), f.token(t, "root"), f.token(t, "ann")
	const put, list = "/api/admin/maintenance-notices/rollout", "/api/maintenance-notices"
	notice := s.Body(t, noticetest.Publish("rollout", revision))
	call(t, h, ann, "PUT", put, notice, 403)
	wantIn(t, call(t, h, root, "PUT", put, notice, 200), "Planned update")
	for _, path := range []string{list, "/api/services"} {
		wantIn(t, call(t, h, ann, "GET", path, "", 200), "Planned update")
	}
	call(t, h, ann, "POST", list+"/rollout/dismiss", `{"issuer":"example-operations","revision":"`+strconv.FormatUint(revision, 10)+`"}`, 204)
	if got := call(t, h, ann, "GET", list, "", 200); got != "{}" {
		t.Errorf("after the dismissal: %s", got)
	}
	wantIn(t, call(t, h, root, "GET", list, "", 200), "Planned update")
	call(t, h, root, "PUT", put, s.Body(t, noticetest.Revoke("rollout", revision+1)), 200)
	call(t, h, root, "PUT", put, notice, 409)
	if got := call(t, h, root, "GET", list, "", 200); got != "{}" {
		t.Errorf("after the revocation: %s", got)
	}
}

// usePinnedSender publishes and revokes a notice as the sender of the startup
// configuration, mtls:flow, which no grant lets do more.
func usePinnedSender(t *testing.T, f fort, m *embed.Module, client *http.Client, s noticetest.Signer, revision uint64) {
	t.Helper()
	h, root, url := m.Handler(), f.token(t, "root"), serveMTLS(t, m)
	defer client.CloseIdleConnections()
	send := func(method, path, body string, want int) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, url+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("%s %s as the sender = %d, want %d", method, path, resp.StatusCode, want)
		}
	}
	const put, list = "/api/admin/maintenance-notices/pinned", "/api/maintenance-notices"
	send("PUT", put, s.Body(t, noticetest.Publish("pinned", revision)), 200)
	wantIn(t, call(t, h, root, "GET", list, "", 200), "Planned update")
	// The first run leaves the grant for the second one, after a restart.
	if revision == 1 {
		call(t, h, root, "POST", "/api/admin/policy/grants", `{"principal_type":"mtls","principal":"flow","role":"super_admin"}`, 201)
	}
	for _, path := range []string{"/api/services", list, "/api/fort-icon", "/api/admin/services", "/v1/routes"} {
		send("GET", path, "", 403)
	}
	send("PUT", put, s.Body(t, noticetest.Revoke("pinned", revision+1)), 200)
	if got := call(t, h, root, "GET", list, "", 200); got != "{}" {
		t.Errorf("after the sender revoked it: %s", got)
	}
}

// fileWriters are the files linked into pkg/embed that may create or change
// files on disk. None of their code runs with a DatabaseURL.
var fileWriters = []string{
	"internal/infra/oidc/cache.go",   // JWKSCacheFile
	"internal/infra/sqlite/store.go", // DBPath
}

var writesFiles = regexp.MustCompile(`\bos\.(Create|CreateTemp|CopyFS|Link|Mkdir|MkdirAll|MkdirTemp|OpenFile|OpenRoot|Rename|Symlink|Truncate|WriteFile)\(|\bParseMultipartForm\(|\.FormFile\(|"os/exec"`)

// A write whose error is only logged leaves no trace in an unwritable directory,
// so new code that writes files has to be looked at and listed.
func testFileWriters(t *testing.T) {
	const root = "github.com/Work-Fort/Pylon/"
	out, err := exec.Command("go", "list", "-deps", "-f",
		`{{$p := .}}{{range .GoFiles}}{{$p.ImportPath}} {{$p.Dir}}/{{.}}{{"\n"}}{{end}}`, ".").Output()
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	for line := range strings.Lines(string(out)) {
		pkg, file, _ := strings.Cut(strings.TrimSpace(line), " ")
		rel, ours := strings.CutPrefix(pkg, root)
		if !ours {
			continue
		}
		source, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if writesFiles.Match(source) {
			found = append(found, rel+"/"+filepath.Base(file))
		}
	}
	slices.Sort(found)
	if !slices.Equal(found, fileWriters) {
		t.Errorf("files that write to disk: %q, want %q; Pylon must not write any with a DatabaseURL", found, fileWriters)
	}
}
