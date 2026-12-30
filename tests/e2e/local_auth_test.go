// SPDX-License-Identifier: Apache-2.0
package e2e

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Work-Fort/Pylon/tests/e2e/harness"
)

const appRedirect = "http://127.0.0.1:16199/auth/callback"

// localInstall runs local-init on a new database and returns the client secret.
func localInstall(t *testing.T, issuer string) (db, secret string) {
	t.Helper()
	db = filepath.Join(t.TempDir(), "pylon.db")
	return db, localInit(t, db, issuer)
}

// localInit runs local-init with Hive as the only service.
func localInit(t *testing.T, db, issuer string) (secret string) {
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
	data, err := os.ReadFile(filepath.Join(out, "scope", "seed.json"))
	if err != nil {
		t.Fatal(err)
	}
	var seed struct {
		OIDC struct {
			ClientSecret string `json:"client_secret"`
		} `json:"oidc"`
	}
	if err := json.Unmarshal(data, &seed); err != nil || seed.OIDC.ClientSecret == "" {
		t.Fatalf("no client secret in scope's seed: %v", err)
	}
	return seed.OIDC.ClientSecret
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
	db, secret := localInstall(t, base)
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
	verifier := random()
	digest := sha256.Sum256([]byte(verifier))
	query := url.Values{
		"response_type": {"code"}, "client_id": {fort.OIDC.ClientID}, "redirect_uri": {appRedirect},
		"scope": {strings.Join(fort.OIDC.Scopes, " ")}, "state": {random()}, "nonce": {random()},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(digest[:])}, "code_challenge_method": {"S256"},
	}
	browser := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	// authorize returns the form that exchanges a new code.
	authorize := func(secret string) url.Values {
		t.Helper()
		resp, err := browser.Get(doc.AuthorizationEndpoint + "?" + query.Encode())
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		callback, err := resp.Location()
		if err != nil || resp.StatusCode != http.StatusFound || !strings.HasPrefix(callback.String(), appRedirect+"?") || callback.Query().Get("state") != query.Get("state") {
			t.Fatalf("authorize = %d to %v, %v", resp.StatusCode, callback, err)
		}
		return url.Values{
			"grant_type": {"authorization_code"}, "client_id": {fort.OIDC.ClientID}, "redirect_uri": {appRedirect},
			"code": {callback.Query().Get("code")}, "code_verifier": {verifier}, "client_secret": {secret},
		}
	}
	refresh := func(token any, secret string) url.Values {
		return url.Values{
			"grant_type": {"refresh_token"}, "client_id": {fort.OIDC.ClientID}, "refresh_token": {token.(string)}, "client_secret": {secret},
		}
	}

	exchange := authorize(secret)
	tokens := postForm(t, doc.TokenEndpoint, exchange, http.StatusOK)
	refreshed := postForm(t, doc.TokenEndpoint, refresh(tokens["refresh_token"], secret), http.StatusOK)

	for _, token := range []any{tokens["id_token"], tokens["access_token"], refreshed["id_token"]} {
		waitServices(t, http.DefaultClient, token.(string), base, "hive")
		call(t, http.DefaultClient, token.(string), "GET", base+"/api/admin/policy/grants", "", http.StatusOK)
	}
	call(t, http.DefaultClient, "", "GET", base+"/api/services", "", http.StatusUnauthorized)
	postForm(t, doc.TokenEndpoint, exchange, http.StatusBadRequest) // the code works once

	// The local user may use every project, but without Hive nobody holds a role.
	backend := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer backend.Close()
	me := tokens["access_token"].(string)
	call(t, http.DefaultClient, me, "POST", base+"/api/admin/endpoints", `{"id":"ep_1","project_id":"prj_1","url":"`+backend.URL+`"}`, http.StatusCreated)
	listen := freeAddr(t)
	_, port, _ := net.SplitHostPort(listen)
	for _, r := range []struct {
		host, role string
		want       int
	}{{"any.test", "", http.StatusOK}, {"role.test", `,"required_role_id":"rl_ops"`, http.StatusForbidden}} {
		call(t, http.DefaultClient, me, "POST", base+"/v1/routes", `{"route":{"project_id":"prj_1","listener":{"protocol":"ROUTE_PROTOCOL_HTTP","port":`+port+
			`,"match":{"host":"`+r.host+`"}},"upstream":{"service_endpoint":{"endpoint_id":"ep_1"}},"access":{"mode":"ROUTE_ACCESS_MODE_AUTHENTICATED"`+r.role+`}}}`, http.StatusCreated)
		if code, _ := get(t, listen, r.host, me); code != r.want {
			t.Errorf("%s: %d, want %d", r.host, code, r.want)
		}
	}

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

	// Replace the secret while the daemon runs.
	latest := postForm(t, doc.TokenEndpoint, authorize(secret), http.StatusOK)["refresh_token"]
	if out, err := resetSecret(t, db, filepath.Join(t.TempDir(), "missing", "secret")); err == nil {
		t.Fatalf("reset into a missing directory succeeded: %s", out)
	}
	latest = postForm(t, doc.TokenEndpoint, refresh(latest, secret), http.StatusOK)["refresh_token"]

	path := filepath.Join(t.TempDir(), "secret")
	out, err := resetSecret(t, db, path)
	if err != nil {
		t.Fatalf("reset: %v\n%s", err, out)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	newSecret := string(data)
	if newSecret == secret || strings.Contains(out, newSecret) {
		t.Error("the secret was not replaced, or it was printed")
	}
	pending := authorize(secret)
	postForm(t, doc.TokenEndpoint, pending, http.StatusUnauthorized)
	postForm(t, doc.TokenEndpoint, refresh(latest, secret), http.StatusUnauthorized)
	postForm(t, doc.TokenEndpoint, refresh(latest, newSecret), http.StatusBadRequest)
	pending.Set("client_secret", newSecret)
	tokens = postForm(t, doc.TokenEndpoint, pending, http.StatusOK)
	postForm(t, doc.TokenEndpoint, refresh(tokens["refresh_token"], newSecret), http.StatusOK)
}

// resetSecret runs local-secret reset and returns what it printed.
func resetSecret(t *testing.T, db, path string) (string, error) {
	t.Helper()
	home := filepath.Join(t.TempDir(), "home")
	cmd := exec.Command(pylonBin, "local-secret", "reset", "--db", db, "--secret-out", path,
		"--owner", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()))
	cmd.Env = append(os.Environ(), "XDG_CONFIG_HOME="+home, "XDG_STATE_HOME="+home)
	out, err := cmd.CombinedOutput()
	// It may run as root, so it must not create the daemon's directories.
	if _, err := os.Stat(home); !os.IsNotExist(err) {
		t.Errorf("local-secret created %s: %v", home, err)
	}
	return string(out), err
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
	good, _ := localInstall(t, "http://127.0.0.1:16180")
	fresh := filepath.Join(t.TempDir(), "fresh.db")
	for name, c := range map[string]struct {
		db, want string
		args     []string
		env      string
	}{
		"not initialized": {db: fresh, want: "local-init"},
		"issuer flag":     {db: good, args: []string{"--oidc-issuer", "http://127.0.0.1:1"}, want: "cannot be combined"},
		"client ID flag":  {db: good, args: []string{"--oidc-client-id", "x"}, want: "cannot be combined"},
		"JWKS URL flag":   {db: good, args: []string{"--oidc-jwks-url", "http://127.0.0.1:1/jwks"}, want: "cannot be combined"},
		"issuer variable": {db: good, env: "PYLON_OIDC_ISSUER=http://127.0.0.1:1", want: "cannot be combined"},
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
