// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/Work-Fort/Proto/wire"

	"github.com/Work-Fort/Pylon/internal/domain"
)

func testSharedUI(files map[string][]byte) *domain.SharedUI {
	sum := sha256.Sum256(files["remoteEntry.js"])
	return &domain.SharedUI{
		BuildID: domain.SharedUIBuildID(files), EntryPath: "remoteEntry.js",
		EntryIntegrity:         "sha256-" + base64.StdEncoding.EncodeToString(sum[:]),
		ShellInterfaceVersions: []uint32{1}, VoidableUI: "0.73.0", VoidableTheme: "0.73.0",
		Modules: []domain.SharedUIModule{{Key: "access", ExportPath: "./access", MinShellInterfaceVersion: 1}},
		Files:   files,
	}
}

func sharedUIServer(t *testing.T, bundle *domain.SharedUI) http.Handler {
	t.Helper()
	srv, err := NewServer(ServerConfig{Registry: NewRegistry(&nopProber{}, nil), Validator: &stubTokenValidator{}, SharedUI: bundle})
	if err != nil {
		t.Fatal(err)
	}
	return srv.Handler
}

func getSharedUI(h http.Handler, method, target string, signedIn bool, change ...func(*http.Request)) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "http://pylon.example"+target, nil)
	if signedIn {
		req.Header.Set("Authorization", "Bearer valid-oidc-jwt")
	}
	for _, c := range change {
		c(req)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func TestSharedUI(t *testing.T) {
	bundle := testSharedUI(map[string][]byte{
		"remoteEntry.js": []byte("export {};"), "assets/a.css": []byte("a{}"), "assets/a.bin": []byte("?"),
	})
	if err := bundle.Validate(); err != nil {
		t.Fatal(err)
	}
	h := sharedUIServer(t, bundle)

	rr := getSharedUI(h, "GET", "/api/shared-ui/manifest", true)
	if rr.Code != 200 || rr.Header().Get("Cache-Control") != "no-store" || rr.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("manifest = %d %v", rr.Code, rr.Header())
	}
	var m pylonv1.SharedUIManifest
	if err := wire.Unmarshal(rr.Body.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	if m.GetBuildId() != bundle.BuildID || m.GetAssetBasePath() != "/api/shared-ui/builds/"+bundle.BuildID+"/" ||
		m.GetEntryPath() != "remoteEntry.js" || m.GetBuiltWithVoidableUi() != "0.73.0" || m.GetBuiltWithVoidableTheme() != "0.73.0" ||
		!slices.Equal(m.GetSupportedShellInterfaceVersions(), []uint32{1}) || len(m.GetModules()) != 1 ||
		m.GetModules()[0].GetExportPath() != "./access" || m.GetModules()[0].GetMinShellInterfaceVersion() != 1 {
		t.Errorf("manifest = %s", rr.Body)
	}

	for path, contentType := range map[string]string{
		"remoteEntry.js": "text/javascript; charset=utf-8", "assets/a.css": "text/css; charset=utf-8", "assets/a.bin": "application/octet-stream",
	} {
		rr := getSharedUI(h, "GET", m.GetAssetBasePath()+path, true)
		if rr.Code != 200 || rr.Body.String() != string(bundle.Files[path]) {
			t.Errorf("%s = %d %q", path, rr.Code, rr.Body)
		}
		for k, want := range map[string]string{
			"Content-Type": contentType, "X-Content-Type-Options": "nosniff", "Cache-Control": "private, max-age=31536000, immutable",
		} {
			if got := rr.Header().Get(k); got != want {
				t.Errorf("%s: %s = %q, want %q", path, k, got, want)
			}
		}
	}
	sum := sha256.Sum256(getSharedUI(h, "GET", m.GetAssetBasePath()+m.GetEntryPath(), true).Body.Bytes())
	if got := "sha256-" + base64.StdEncoding.EncodeToString(sum[:]); got != m.GetEntryIntegrity() {
		t.Errorf("the entry has integrity %s, the manifest says %s", got, m.GetEntryIntegrity())
	}

	for _, path := range []string{"/api/shared-ui/manifest", m.GetAssetBasePath() + "remoteEntry.js", m.GetAssetBasePath() + "none"} {
		if rr := getSharedUI(h, "GET", path, false); rr.Code != 401 {
			t.Errorf("%s without sign-in = %d, want 401", path, rr.Code)
		}
	}
}

// The cases are from Proto's contract-tests/pylon_shared_ui_manifest.json.
func TestSharedUIAssetContract(t *testing.T) {
	raw, err := os.ReadFile("testdata/shared_ui_manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Assets struct {
			Served struct {
				BuildID string `json:"build_id"`
				Files   []string
			}
			Requests []struct {
				ID, Path string
				Status   int
			}
		}
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	served := vectors.Assets.Served
	bundle := &domain.SharedUI{BuildID: served.BuildID, Files: map[string][]byte{}}
	for _, f := range served.Files {
		bundle.Files[f] = []byte(f)
	}
	h := sharedUIServer(t, bundle)
	if len(vectors.Assets.Requests) == 0 {
		t.Fatal("no cases")
	}
	for _, req := range vectors.Assets.Requests {
		if rr := getSharedUI(h, "GET", req.Path, true); rr.Code != req.Status {
			t.Errorf("%s: %s = %d, want %d", req.ID, req.Path, rr.Code, req.Status)
		}
	}
	base := "/api/shared-ui/builds/" + served.BuildID + "/"
	for _, path := range []string{
		base + "assets%2Faccess-1a2b.js", base + "assets%2faccess-1a2b.js", base + "%72emoteEntry.js", base + "/remoteEntry.js",
		base + "./remoteEntry.js", base + "remoteEntry.js/", base + `assets%5Caccess-1a2b.js`, base + `..%5CremoteEntry.js`,
		base + "assets", base + "%2e%2e%2f%2e%2e%2fmanifest", base + "../../manifest", "/api/shared-ui/builds/" + served.BuildID,
		"/api/shared-ui/builds/", "/api/shared-ui/", "/api/shared-ui//manifest", "/api/shared-ui/manifest/",
	} {
		rr := getSharedUI(h, "GET", path, true)
		if rr.Code != 404 || rr.Header().Get("Location") != "" {
			t.Errorf("%s = %d to %q, want 404", path, rr.Code, rr.Header().Get("Location"))
		}
	}
}

func TestSharedUIAbsent(t *testing.T) {
	h := sharedUIServer(t, nil)
	for _, path := range []string{"/api/shared-ui/manifest", "/api/shared-ui/builds/" + strings.Repeat("0", 64) + "/remoteEntry.js", "/api/shared-ui/builds//x"} {
		if rr := getSharedUI(h, "GET", path, true); rr.Code != 404 || rr.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s = %d %v, want 404 that isn't cached", path, rr.Code, rr.Header())
		}
	}
	if rr := getSharedUI(h, "GET", "/api/shared-ui/manifest", false); rr.Code != 401 {
		t.Errorf("without sign-in = %d, want 401", rr.Code)
	}
}

// Pages of hosted apps never reach the bundle, even with a token.
func TestSharedUIRefusesApps(t *testing.T) {
	bundle := testSharedUI(map[string][]byte{"remoteEntry.js": []byte("export {};")})
	h := sharedUIServer(t, bundle)
	hosted := RefuseAppHosts(func() string { return "apps.example" }, h)
	local := RefuseLocalApps(16999, h)
	host := func(name string) func(*http.Request) { return func(r *http.Request) { r.Host = name } }
	for _, path := range []string{"/api/shared-ui/manifest", "/api/shared-ui/builds/" + bundle.BuildID + "/remoteEntry.js"} {
		for name, tc := range map[string]struct {
			h    http.Handler
			from func(*http.Request)
			want int
		}{
			"app host":         {hosted, host("game.apps.example"), 404},
			"Pylon's host":     {hosted, host("pylon.example"), 200},
			"local app host":   {local, host("game.localhost:16999"), 404},
			"local app origin": {local, func(r *http.Request) { r.Header.Set("Origin", "http://game.localhost:16999") }, 403},
			"local Pylon":      {local, host("127.0.0.1:16999"), 200},
		} {
			if rr := getSharedUI(tc.h, "GET", path, true, tc.from); rr.Code != tc.want {
				t.Errorf("%s from %s = %d, want %d", path, name, rr.Code, tc.want)
			}
		}
	}
}
