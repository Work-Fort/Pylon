// SPDX-License-Identifier: Apache-2.0
package e2e

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Work-Fort/Pylon/tests/e2e/harness"
)

const appRedirect = "http://127.0.0.1:16199/auth/callback"

// localInstall runs local-init on a new database.
func localInstall(t *testing.T, issuer string) (db string) {
	t.Helper()
	db = filepath.Join(t.TempDir(), "pylon.db")
	localInit(t, db, issuer)
	return db
}

// localInit runs local-init with Hive as the only service.
func localInit(t *testing.T, db, issuer string) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "seed")
	t.Cleanup(func() {
		for _, c := range []string{"scope", "hive"} {
			os.Chmod(filepath.Join(out, c), 0o700)
		}
	})
	args := []string{
		"local-init", "--db", db, "--seed-out", out,
		"--issuer", issuer, "--jwks-url", "http://pylon:18000/.well-known/jwks.json",
		"--user-name", "john.doe", "--services", "hive",
		"--service-url", "hive=http://127.0.0.1:16182", "--probe-url", "hive=" + manifestService(t, "hive"),
		"--peer-url", "hive=http://hive:8080", "--worker-scopes", "hive=a:read",
	}
	for _, c := range []string{"pylon", "scope", "hive"} {
		args = append(args, "--owner", fmt.Sprintf("%s=%d:%d", c, os.Getuid(), os.Getgid()))
	}
	if output, err := exec.Command(pylonBin, args...).CombinedOutput(); err != nil {
		t.Fatalf("local-init: %v\n%s", err, output)
	}
}

func postForm(t *testing.T, endpoint string, form url.Values, want int) map[string]any {
	t.Helper()
	resp, err := http.PostForm(endpoint, form)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || resp.StatusCode != want {
		t.Fatalf("POST %s = %d %v (%v), want %d", endpoint, resp.StatusCode, out, err, want)
	}
	return out
}

// TestLocalAuth_SignIn signs in the way the WorkFort application does.
func TestLocalAuth_SignIn(t *testing.T) {
	addr := freeAddr(t)
	base := "http://" + addr
	db := localInstall(t, base)
	d, err := harness.StartDaemon(pylonBin, addr, harness.WithLocalAuth(), harness.WithArgs("--db-path", db))
	if err != nil {
		t.Fatal(err)
	}
	defer d.StopFatal(t)

	var fort struct {
		OIDC struct {
			IssuerURL string   `json:"issuer_url"`
			ClientID  string   `json:"client_id"`
			Scopes    []string `json:"scopes"`
		} `json:"oidc"`
	}
	if err := json.Unmarshal(call(t, http.DefaultClient, "", "GET", base+"/api/discovery", "", http.StatusOK), &fort); err != nil {
		t.Fatal(err)
	}
	if fort.OIDC.IssuerURL != base || fort.OIDC.ClientID != "workfort-app" {
		t.Fatalf("fort discovery = %+v", fort)
	}
	var doc struct {
		AuthorizationEndpoint string `json:"authorization_endpoint"`
		TokenEndpoint         string `json:"token_endpoint"`
	}
	if err := json.Unmarshal(call(t, http.DefaultClient, "", "GET", fort.OIDC.IssuerURL+"/.well-known/openid-configuration", "", http.StatusOK), &doc); err != nil {
		t.Fatal(err)
	}

	random := func() string {
		b := make([]byte, 32)
		rand.Read(b)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	verifier, state := random(), random()
	digest := sha256.Sum256([]byte(verifier))
	query := url.Values{
		"response_type": {"code"}, "client_id": {fort.OIDC.ClientID}, "redirect_uri": {appRedirect},
		"scope": {strings.Join(fort.OIDC.Scopes, " ")}, "state": {state}, "nonce": {random()},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(digest[:])}, "code_challenge_method": {"S256"},
	}
	browser := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := browser.Get(doc.AuthorizationEndpoint + "?" + query.Encode())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	callback, err := resp.Location()
	if err != nil || resp.StatusCode != http.StatusFound || !strings.HasPrefix(callback.String(), appRedirect+"?") || callback.Query().Get("state") != state {
		t.Fatalf("authorize = %d to %v, %v", resp.StatusCode, callback, err)
	}

	exchange := url.Values{
		"grant_type": {"authorization_code"}, "client_id": {fort.OIDC.ClientID}, "redirect_uri": {appRedirect},
		"code": {callback.Query().Get("code")}, "code_verifier": {verifier},
	}
	tokens := postForm(t, doc.TokenEndpoint, exchange, http.StatusOK)
	refreshed := postForm(t, doc.TokenEndpoint, url.Values{
		"grant_type": {"refresh_token"}, "client_id": {fort.OIDC.ClientID}, "refresh_token": {tokens["refresh_token"].(string)},
	}, http.StatusOK)

	for _, token := range []any{tokens["id_token"], tokens["access_token"], refreshed["id_token"]} {
		waitServices(t, http.DefaultClient, token.(string), base, "hive")
		call(t, http.DefaultClient, token.(string), "GET", base+"/api/admin/policy/grants", "", http.StatusOK)
	}
	call(t, http.DefaultClient, "", "GET", base+"/api/services", "", http.StatusUnauthorized)
	postForm(t, doc.TokenEndpoint, exchange, http.StatusBadRequest) // the code works once

	// Services reach the daemon under its container name: keys only.
	for path, want := range map[string]int{
		"/.well-known/jwks.json":              http.StatusOK,
		"/oauth2/authorize?" + query.Encode(): http.StatusMisdirectedRequest,
	} {
		req, err := http.NewRequest("GET", base+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "pylon:18000"
		resp, err := browser.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("GET %s as pylon:18000 = %d %s, want %d", path, resp.StatusCode, body, want)
		}
	}
}

func TestLocalAuth_AbsentWithoutFlag(t *testing.T) {
	d := startDaemon(t)
	defer d.StopFatal(t)
	for _, path := range []string{"/.well-known/openid-configuration", "/.well-known/jwks.json", "/oauth2/authorize", "/oauth2/token"} {
		call(t, http.DefaultClient, "", "GET", "http://"+d.Addr()+path, "", http.StatusUnauthorized)
		call(t, http.DefaultClient, d.SignJWT("u", "u", ""), "GET", "http://"+d.Addr()+path, "", http.StatusNotFound)
	}
}

func TestLocalAuth_RefusesToStart(t *testing.T) {
	good := localInstall(t, "http://127.0.0.1:16180")
	fresh := filepath.Join(t.TempDir(), "fresh.db")
	for name, c := range map[string]struct {
		db, want string
		args     []string
		env      string
	}{
		"not initialized":     {db: fresh, want: "local-init"},
		"issuer flag":         {db: good, args: []string{"--oidc-issuer", "http://127.0.0.1:1"}, want: "cannot be combined"},
		"client ID flag":      {db: good, args: []string{"--oidc-client-id", "x"}, want: "cannot be combined"},
		"issuer variable":     {db: good, env: "PYLON_OIDC_ISSUER=http://127.0.0.1:1", want: "cannot be combined"},
		"issuer not loopback": {db: localInstall(t, "http://pylon:18000"), want: "loopback"},
	} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			cmd := exec.CommandContext(t.Context(), "timeout", append([]string{"10", pylonBin,
				"daemon", "--local-auth", "--log-level", "disabled", "--port", "0", "--db-path", c.db}, c.args...)...)
			cmd.Env = append(os.Environ(), "XDG_CONFIG_HOME="+home, "XDG_STATE_HOME="+home, c.env)
			out, err := cmd.CombinedOutput()
			if cmd.ProcessState.ExitCode() != 1 || !strings.Contains(string(out), c.want) {
				t.Errorf("daemon: %v, output %q; want exit 1 and %q", err, out, c.want)
			}
		})
	}

	// The refused start must not have claimed the database.
	localInit(t, fresh, "http://127.0.0.1:16180")
}
