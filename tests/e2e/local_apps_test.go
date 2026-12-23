// SPDX-License-Identifier: Apache-2.0
package e2e

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Work-Fort/Pylon/tests/e2e/harness"
)

// localToken signs in to a --local-auth daemon.
func localToken(t *testing.T, base, secret string) string {
	t.Helper()
	verifier := strings.Repeat("v", 43)
	digest := sha256.Sum256([]byte(verifier))
	hc := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := hc.Get(base + "/oauth2/authorize?" + url.Values{
		"response_type": {"code"}, "client_id": {"workfort-app"}, "redirect_uri": {appRedirect}, "scope": {"openid"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(digest[:])}, "code_challenge_method": {"S256"},
	}.Encode())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	callback, err := resp.Location()
	if err != nil {
		t.Fatalf("authorize = %d, %v", resp.StatusCode, err)
	}
	return postForm(t, base+"/oauth2/token", url.Values{
		"grant_type": {"authorization_code"}, "client_id": {"workfort-app"}, "redirect_uri": {appRedirect},
		"code": {callback.Query().Get("code")}, "code_verifier": {verifier}, "client_secret": {secret},
	}, http.StatusOK)["access_token"].(string)
}

// send makes one request to addr under another Host and returns the answer.
func send(t *testing.T, hc *http.Client, method, target, host, body string, headers map[string]string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, target, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, string(out)
}

func portOf(t *testing.T, addr string) string {
	t.Helper()
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	return port
}

// redeemChecked does what a browser does at the launch URL u, the check of the
// browser included, and returns the session cookie. addr is where Pylon listens.
func redeemChecked(t *testing.T, addr string, u *url.URL) *http.Cookie {
	t.Helper()
	const check = "/.well-known/workfort/browser-check/"
	post := func(host, path, body string, cookie *http.Cookie, status int) *http.Response {
		t.Helper()
		headers := map[string]string{"Origin": "http://" + host}
		if cookie != nil {
			headers["Cookie"] = cookie.Name + "=" + cookie.Value
		}
		resp, out := send(t, http.DefaultClient, "POST", "http://"+addr+path, host, body, headers)
		if resp.StatusCode != status {
			t.Fatalf("%s = %d %s, want %d", path, resp.StatusCode, out, status)
		}
		return resp
	}
	resp := post(u.Host, u.Path+"redeem", `{"ticket":"`+u.Fragment+`"}`, nil, http.StatusPreconditionRequired)
	page, err := resp.Location()
	if err != nil || page.Path != check || page.Host == u.Host || page.Port() != u.Port() || len(resp.Cookies()) != 1 {
		t.Fatalf("the check is at %v, %v", page, err)
	}
	pending := resp.Cookies()[0]
	proof := post(page.Host, check+"cookie", "", nil, http.StatusNoContent).Cookies()[0]
	post(page.Host, check+"passed", "", nil, http.StatusConflict)
	if back := post(page.Host, check+"passed", "", proof, http.StatusNoContent).Header.Get("Location"); back != "http://"+u.Host+u.Path {
		t.Fatalf("the check returns to %s", back)
	}
	return post(u.Host, u.Path+"redeem", "{}", pending, http.StatusOK).Cookies()[0]
}

// TestLocalApps opens an app on a single computer: local-init --app-gateway,
// the daemon, a Combine that takes only Pylon's key, and a restart.
func TestLocalApps(t *testing.T) {
	var key atomic.Value
	key.Store("")
	combine := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if k := key.Load().(string); k == "" || r.Header.Get("Authorization") != "Bearer "+k || r.Header.Get("X-WorkFort-User-Subject") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/v1/bundles/manifests/prj/"):
			io.WriteString(w, `{"launch":{"entry_point":"index.html","title":"App"}}`) //nolint:errcheck // test
		case strings.HasPrefix(r.URL.Path, "/api/v1/bundles/files/prj/"):
			io.WriteString(w, "app page") //nolint:errcheck // test
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer combine.Close()

	dir := t.TempDir()
	db := filepath.Join(dir, "data", "pylon.db")
	addr := freeAddr(t)
	base := "http://" + addr
	init := func(extra ...string) {
		t.Helper()
		out := filepath.Join(dir, "seed")
		args := append(localInitArgs(t, db, out, []string{"combine"}), extra...)
		args[slices.Index(args, "http://127.0.0.1:16180")] = base
		args[slices.Index(args, "combine=http://combine:8080/api")] = "combine=" + combine.URL + "/api"
		if output, err := exec.Command(pylonBin, args...).CombinedOutput(); err != nil {
			t.Fatalf("local-init: %v\n%s", err, output)
		}
	}
	init()
	_, raw := readSeed(t, dir, "scope")
	var seed struct {
		OIDC struct {
			ClientSecret string `json:"client_secret"`
		} `json:"oidc"`
	}
	if err := json.Unmarshal([]byte(raw), &seed); err != nil {
		t.Fatal(err)
	}

	ca := newCA(t)
	certPEM, keyPEM := ca.issue(t, x509.ExtKeyUsageServerAuth, "127.0.0.1")
	files := map[string][]byte{"tls.crt": certPEM, "tls.key": keyPEM, "ca.crt": ca.pem}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	appPort, publicPort := portOf(t, freeAddr(t)), portOf(t, freeAddr(t))
	mtlsAddr, metricsAddr := freeAddr(t), freeAddr(t)
	start := func() *harness.Daemon {
		t.Helper()
		d, err := harness.StartDaemon(pylonBin, addr, harness.WithLocalAuth(), harness.WithArgs("--db-path", db,
			"--local-app-port", appPort, "--local-app-public-port", publicPort, "--metrics-addr", metricsAddr, "--mtls-addr", mtlsAddr,
			"--mtls-cert", filepath.Join(dir, "tls.crt"), "--mtls-key", filepath.Join(dir, "tls.key"), "--mtls-ca-cert", filepath.Join(dir, "ca.crt")))
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	route := func(label, app string) string {
		return `{"route":{"project_id":"prj","listener":{"protocol":"ROUTE_PROTOCOL_HTTP","port":` + appPort +
			`,"match":{"host":"` + label + `.localhost"}},"upstream":{"static_bundle":{"app_id":"` + app + `","digest":"` +
			strings.Repeat("a", 64) + `"}},"access":{"mode":"ROUTE_ACCESS_MODE_TICKET"}}}`
	}
	hc := http.DefaultClient

	// Without the key the feature stays off, and the rest works.
	d := start()
	token := localToken(t, base, seed.OIDC.ClientSecret)
	call(t, hc, token, "POST", base+"/v1/routes", route("one", "app1"), http.StatusUnprocessableEntity)
	call(t, hc, token, "POST", base+"/api/apps/launch", `{"project_id":"prj","app_id":"app1"}`, http.StatusNotFound)
	refuseLocalhost := func() {
		t.Helper()
		for _, body := range []string{`{"url":"http://localhost:3000"}`, `{"url":"http://127.0.0.1:3000","probe_url":"http://a.localhost:3000"}`} {
			call(t, hc, token, "POST", base+"/api/admin/services", body, http.StatusBadRequest)
			call(t, hc, token, "PUT", base+"/api/admin/services/any", body, http.StatusBadRequest)
		}
	}
	refuseLocalhost()
	d.StopFatal(t)

	// The update path of an install that has no key yet.
	if err := os.Rename(filepath.Join(dir, "seed"), filepath.Join(dir, "first-seed")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, c := range []string{"scope", "combine"} {
			os.Chmod(filepath.Join(dir, "first-seed", c), 0o700) //nolint:errcheck // for TempDir's cleanup
		}
	})
	init("--app-gateway")
	update, _ := readSeed(t, dir, "combine")
	key.Store(update.Identities[0].Keys[0])

	d = start()
	token = localToken(t, base, seed.OIDC.ClientSecret)
	call(t, hc, token, "POST", base+"/v1/routes", route("one", "app1"), http.StatusCreated)
	call(t, hc, token, "POST", base+"/v1/routes", route("two", "app2"), http.StatusCreated)
	refuseLocalhost()
	launch := func(app string) *url.URL {
		t.Helper()
		var out struct {
			LaunchURL string `json:"launch_url"`
		}
		if err := json.Unmarshal(call(t, hc, token, "POST", base+"/api/apps/launch", `{"project_id":"prj","app_id":"`+app+`"}`, http.StatusOK), &out); err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(out.LaunchURL)
		if err != nil {
			t.Fatal("the launch URL is not a URL")
		}
		return u
	}
	one, two := launch("app1"), launch("app2")
	if one.Scheme != "http" || one.Host != "one.localhost:"+publicPort || two.Host != "two.localhost:"+publicPort {
		t.Fatalf("apps open at %s://%s and %s", one.Scheme, one.Host, two.Host)
	}
	origin := "http://" + one.Host
	c := redeemChecked(t, "127.0.0.1:"+appPort, one)
	if !strings.HasPrefix(c.Name, "__Host-") || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
		t.Error("the cookie is weaker than on a fort")
	}
	session := map[string]string{"Cookie": c.Name + "=" + c.Value}
	open := func() {
		t.Helper()
		for _, ip := range []string{"127.0.0.1", "[::1]"} {
			if resp, body := send(t, hc, "GET", "http://"+ip+":"+appPort+"/index.html", one.Host, "", session); resp.StatusCode != http.StatusOK || body != "app page" {
				t.Errorf("file through %s = %d %s", ip, resp.StatusCode, body)
			}
		}
	}
	open()

	// No other listener answers for an app's address or to its pages.
	for name, l := range map[string]struct {
		hc           *http.Client
		target, host string
	}{
		"main":    {hc, base + "/v1/health", addr},
		"sign-in": {hc, base + "/oauth2/token", addr},
		"metrics": {hc, "http://" + metricsAddr + "/metrics", metricsAddr},
		"mTLS":    {ca.client(t, "agent"), "https://" + mtlsAddr + "/v1/health", mtlsAddr},
	} {
		if resp, _ := send(t, l.hc, "GET", l.target, one.Host, "", nil); resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s at the app's address = %d, want 404", name, resp.StatusCode)
		}
		if resp, _ := send(t, l.hc, "POST", l.target, l.host, "", map[string]string{"Origin": origin}); resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s for the app's page = %d, want 403", name, resp.StatusCode)
		}
		upgrade := map[string]string{"Origin": origin, "Connection": "Upgrade", "Upgrade": "websocket"}
		if resp, _ := send(t, l.hc, "GET", l.target, l.host, "", upgrade); resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s for the app's WebSocket = %d, want 403", name, resp.StatusCode)
		}
	}
	d.StopFatal(t)

	d = start()
	defer d.StopFatal(t)
	open()
	token = localToken(t, base, seed.OIDC.ClientSecret)
	if again := launch("app1"); again.Host != one.Host {
		t.Errorf("after a restart the app opens at %s, want %s", again.Host, one.Host)
	}
}

// The site of apps must not hold the fort's own address.
func TestLocalAppsRefuseLocalhostIssuer(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "pylon.db")
	args := localInitArgs(t, db, filepath.Join(dir, "seed"), []string{"combine"})
	args[slices.Index(args, "http://127.0.0.1:16180")] = "http://localhost:16180"
	if out, err := exec.Command(pylonBin, append(args, "--app-gateway")...).CombinedOutput(); err != nil {
		t.Fatalf("local-init: %v\n%s", err, out)
	}
	d, err := harness.StartDaemon(pylonBin, "127.0.0.1:0", harness.WithLocalAuth(),
		harness.WithArgs("--db-path", db, "--local-app-port", portOf(t, freeAddr(t)), "--log-stderr", "--log-level", "warn"))
	if err == nil {
		d.StopFatal(t)
		t.Fatal("daemon started")
	}
	if !strings.Contains(err.Error(), "use 127.0.0.1 in the issuer") {
		t.Errorf("unclear error: %v", err)
	}
}
