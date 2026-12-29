// SPDX-License-Identifier: Apache-2.0
package e2e

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Work-Fort/Pylon/tests/e2e/harness"
)

// The binary has the bundle of shared UI that `mise run build:shared-ui` made,
// and serves it to signed-in callers only.
func TestSharedUI(t *testing.T) {
	ca := newCA(t)
	certPEM, keyPEM := ca.issue(t, x509.ExtKeyUsageServerAuth, "localhost")
	dir, mtlsAddr := t.TempDir(), freeAddr(t)
	for name, data := range map[string][]byte{"tls.crt": certPEM, "tls.key": keyPEM, "ca.crt": ca.pem} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	d := startDaemon(t, harness.WithArgs("--bootstrap-admin", "root", "--combine-url", "https://127.0.0.1:1", "--combine-cert", "none.crt", "--combine-key", "none.key",
		"--mtls-addr", mtlsAddr, "--mtls-cert", filepath.Join(dir, "tls.crt"), "--mtls-key", filepath.Join(dir, "tls.key"), "--mtls-client-ca", filepath.Join(dir, "ca.crt"), "--mtls-san-suffix", ".agents.example.com"))
	defer d.StopFatal(t)
	base := "http://" + d.Addr()
	token := d.SignJWT("1", "ada", "Ada")
	hc := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := func(path, token string, want int) (http.Header, []byte) {
		t.Helper()
		// Opaque, so that the client sends the path as it is.
		req, err := http.NewRequest("GET", base+"/", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.URL.Opaque = path
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != want {
			t.Errorf("GET %s = %d, want %d", path, resp.StatusCode, want)
		}
		return resp.Header, body
	}

	header, body := get("/api/shared-ui/manifest", token, http.StatusOK)
	if t.Failed() {
		t.Fatal("this Pylon has no bundle: `mise run e2e` builds it first, or run `mise run build:shared-ui`")
	}
	var m struct {
		BuildID   string   `json:"build_id"`
		Base      string   `json:"asset_base_path"`
		Entry     string   `json:"entry_path"`
		Integrity string   `json:"entry_integrity"`
		Versions  []uint32 `json:"supported_shell_interface_versions"`
		UI        string   `json:"built_with_voidable_ui"`
		Theme     string   `json:"built_with_voidable_theme"`
		Modules   []struct {
			Key    string `json:"key"`
			Export string `json:"export_path"`
		} `json:"modules"`
	}
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatalf("manifest %s: %v", body, err)
	}
	if header.Get("Cache-Control") != "no-store" || header.Get("Content-Type") != "application/json" {
		t.Errorf("manifest headers = %v", header)
	}
	if m.Base != "/api/shared-ui/builds/"+m.BuildID+"/" || len(m.Versions) != 1 || m.Versions[0] != 1 || m.UI == "" || m.Theme == "" ||
		len(m.Modules) != 1 || m.Modules[0].Key != "access" || m.Modules[0].Export != "./access" {
		t.Errorf("manifest = %s", body)
	}

	header, body = get(m.Base+m.Entry, token, http.StatusOK)
	for k, want := range map[string]string{
		"Content-Type": "text/javascript; charset=utf-8", "X-Content-Type-Options": "nosniff",
		"Cache-Control": "private, max-age=31536000, immutable",
	} {
		if got := header.Get(k); got != want {
			t.Errorf("entry %s = %q, want %q", k, got, want)
		}
	}
	sum := sha256.Sum256(body)
	if got := "sha256-" + base64.StdEncoding.EncodeToString(sum[:]); got != m.Integrity {
		t.Errorf("entry has integrity %s, the manifest says %s", got, m.Integrity)
	}

	get("/api/shared-ui/manifest", "", http.StatusUnauthorized)
	get(m.Base+m.Entry, "", http.StatusUnauthorized)

	other := "/api/shared-ui/builds/" + strings.Repeat("0", 64) + "/"
	for _, path := range []string{
		other + m.Entry, m.Base, strings.TrimSuffix(m.Base, "/"), m.Base + "none.js", m.Base + "manifest.json", m.Base + ".gitkeep",
		m.Base + "x/../" + m.Entry, m.Base + "x/%2e%2e/" + m.Entry, m.Base + "x%2F..%2F" + m.Entry, other + "../" + m.BuildID + "/" + m.Entry,
	} {
		if header, _ := get(path, token, http.StatusNotFound); header.Get("Location") != "" {
			t.Errorf("GET %s redirects to %s", path, header.Get("Location"))
		}
	}

	// Agents get the same with their certificate, and nothing without one.
	agent, nobody := ca.client(t, "flow.agents.example.com"), ca.client(t)
	for _, path := range []string{"/api/shared-ui/manifest", m.Base + m.Entry} {
		call(t, agent, "", "GET", "https://"+mtlsAddr+path, "", http.StatusOK)
		if resp, err := nobody.Get("https://" + mtlsAddr + path); err == nil {
			resp.Body.Close()
			t.Errorf("GET %s without a certificate = %d, want a refused connection", path, resp.StatusCode)
		}
	}
	call(t, agent, "", "GET", "https://"+mtlsAddr+other+m.Entry, "", http.StatusNotFound)

	// Hosted apps run on hosts under the app domain.
	call(t, http.DefaultClient, d.SignJWT("1", "root", "Root"), "PATCH", base+"/api/admin/settings", `{"public_url":"https://pylon.fort.example","app_domain":"apps.example"}`, http.StatusOK)
	auth := map[string]string{"Authorization": "Bearer " + token}
	for host, want := range map[string]int{"game.apps.example": http.StatusNotFound, "pylon.fort.example": http.StatusOK} {
		for _, path := range []string{"/api/shared-ui/manifest", m.Base + m.Entry} {
			if resp, _ := send(t, hc, "GET", base+path, host, "", auth); resp.StatusCode != want {
				t.Errorf("GET %s on %s = %d, want %d", path, host, resp.StatusCode, want)
			}
		}
	}
}
