// SPDX-License-Identifier: Apache-2.0
package e2e

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Work-Fort/Pylon/tests/e2e/harness"
)

const browserCheckPath = "/.well-known/workfort/browser-check/"

// browsers are the programs to test with, by the names they are installed under.
// The environment variable names another one.
var browsers = map[string]struct {
	env      string
	programs []string
	args     func(profile string) []string
}{
	"Chromium": {"PYLON_TEST_CHROMIUM", []string{"chromium", "chromium-browser", "google-chrome", "google-chrome-stable"},
		func(profile string) []string {
			return []string{"--headless", "--no-sandbox", "--disable-gpu", "--no-first-run", "--disable-dev-shm-usage",
				"--remote-debugging-port=0", "--user-data-dir=" + profile}
		}},
	"Firefox": {"PYLON_TEST_FIREFOX", []string{"firefox", "firefox-esr"},
		func(profile string) []string { return []string{"--headless", "--no-remote", "--profile", profile} }},
}

func findBrowser(t *testing.T, name string) string {
	t.Helper()
	b := browsers[name]
	if p := os.Getenv(b.env); p != "" {
		return p
	}
	for _, p := range b.programs {
		if found, err := exec.LookPath(p); err == nil {
			return found
		}
	}
	t.Skipf("%s is not installed (or set %s)", name, b.env)
	return ""
}

// openBrowser opens target in a new profile until the test ends.
func openBrowser(t *testing.T, name, target string) {
	t.Helper()
	profile, err := os.MkdirTemp("", "pylon-browser-")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, findBrowser(t, name), append(browsers[name].args(profile), target)...)
	cmd.Env = append(os.Environ(), "HOME="+profile)
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		cmd.Wait()            //nolint:errcheck // it was killed
		os.RemoveAll(profile) //nolint:errcheck // its children may still write
	})
}

// forwarder stands between the browser and Pylon's app port, as the published
// port of a container does, and records the answers as "METHOD path status".
type forwarder struct {
	port string

	mu   sync.Mutex
	seen []string
}

// forward listens at the public port on the given loopback addresses. edit may
// change answers, to stand in for a browser that treats them wrongly.
func forward(t *testing.T, publicPort, appPort string, edit func(*http.Response), ips ...string) *forwarder {
	t.Helper()
	f := &forwarder{port: publicPort}
	proxy := httputil.NewSingleHostReverseProxy(&url.URL{Scheme: "http", Host: "127.0.0.1:" + appPort})
	proxy.ModifyResponse = func(r *http.Response) error {
		if edit != nil {
			edit(r)
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		f.seen = append(f.seen, r.Request.Method+" "+r.Request.URL.Path+" "+r.Status[:3])
		return nil
	}
	for _, ip := range ips {
		ln, err := net.Listen("tcp", net.JoinHostPort(ip, publicPort))
		if err != nil {
			t.Fatal(err)
		}
		srv := &http.Server{Handler: proxy}
		go srv.Serve(ln)                  //nolint:errcheck // until Close
		t.Cleanup(func() { srv.Close() }) //nolint:errcheck // best effort
	}
	return f
}

func (f *forwarder) answers() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.seen)
}

// waitFor waits until the browser got this answer n times.
func (f *forwarder) waitFor(t *testing.T, answer string, n int) {
	t.Helper()
	deadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) {
		count := 0
		for _, a := range f.answers() {
			if a == answer {
				count++
			}
		}
		if count >= n {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("the browser never got %q; it got %v", answer, f.answers())
}

// localApp is a daemon on a single computer that serves one app.
type localApp struct {
	base, appPort, publicPort, token string
}

func startLocalApp(t *testing.T) localApp {
	t.Helper()
	combine := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/v1/bundles/manifests/prj/") {
			io.WriteString(w, `{"launch":{"entry_point":"index.html","title":"App"}}`) //nolint:errcheck // test
			return
		}
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, "app page") //nolint:errcheck // test
	}))
	t.Cleanup(combine.Close)
	dir := t.TempDir()
	db, addr := filepath.Join(dir, "data", "pylon.db"), freeAddr(t)
	a := localApp{base: "http://" + addr, appPort: portOf(t, freeAddr(t)), publicPort: portOf(t, freeAddr(t))}
	args := append(localInitArgs(t, db, filepath.Join(dir, "seed"), []string{"combine"}), "--app-gateway")
	args[slices.Index(args, "http://127.0.0.1:16180")] = a.base
	args[slices.Index(args, "combine=http://combine:8080/api")] = "combine=" + combine.URL + "/api"
	if out, err := exec.Command(pylonBin, args...).CombinedOutput(); err != nil {
		t.Fatalf("local-init: %v\n%s", err, out)
	}
	_, raw := readSeed(t, dir, "scope")
	var seed struct {
		OIDC struct {
			ClientSecret string `json:"client_secret"`
		} `json:"oidc"`
	}
	if err := json.Unmarshal([]byte(raw), &seed); err != nil {
		t.Fatal(err)
	}
	d, err := harness.StartDaemon(pylonBin, addr, harness.WithLocalAuth(), harness.WithArgs("--db-path", db,
		"--local-app-port", a.appPort, "--local-app-public-port", a.publicPort))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.StopFatal(t) })
	a.token = localToken(t, a.base, seed.OIDC.ClientSecret)
	call(t, http.DefaultClient, a.token, "POST", a.base+"/v1/routes", `{"route":{"project_id":"prj","listener":{"protocol":"ROUTE_PROTOCOL_HTTP","port":`+
		a.appPort+`,"match":{"host":"one.localhost"}},"upstream":{"static_bundle":{"app_id":"app1","digest":"`+strings.Repeat("a", 64)+
		`"}},"access":{"mode":"ROUTE_ACCESS_MODE_TICKET"}}}`, http.StatusCreated)
	return a
}

func (a localApp) launch(t *testing.T) string {
	t.Helper()
	var out struct {
		LaunchURL string `json:"launch_url"`
	}
	if err := json.Unmarshal(call(t, http.DefaultClient, a.token, "POST", a.base+"/api/apps/launch", `{"project_id":"prj","app_id":"app1"}`, http.StatusOK), &out); err != nil {
		t.Fatal(err)
	}
	return out.LaunchURL
}

type checkBody struct {
	Check struct {
		ID, URL, State string
		Failures       []string
	}
}

// beginCheck begins a check through the API and returns its ID and page.
func (a localApp) beginCheck(t *testing.T) (id, page string) {
	t.Helper()
	var out checkBody
	if err := json.Unmarshal(call(t, http.DefaultClient, a.token, "POST", a.base+"/v1/browser-checks", "{}", http.StatusCreated), &out); err != nil {
		t.Fatal(err)
	}
	return out.Check.ID, out.Check.URL
}

// waitForResult reads the check until it ends, as a caller does.
func (a localApp) waitForResult(t *testing.T, id, state string, failures ...string) {
	t.Helper()
	deadline := time.Now().Add(65 * time.Second)
	for time.Now().Before(deadline) {
		var out checkBody
		if err := json.Unmarshal(call(t, http.DefaultClient, a.token, "GET", a.base+"/v1/browser-checks/"+id, "", http.StatusOK), &out); err != nil {
			t.Fatal(err)
		}
		switch got := out.Check; got.State {
		case "BROWSER_CHECK_STATE_PENDING", "BROWSER_CHECK_STATE_RUNNING":
			time.Sleep(100 * time.Millisecond)
		default:
			if got.State != state || !slices.Equal(got.Failures, failures) {
				t.Errorf("check ended as %s %v, want %s %v", got.State, got.Failures, state, failures)
			}
			return
		}
	}
	t.Fatal("the check never ended")
}

const (
	redeemPath   = "POST /.well-known/workfort/app-launch/redeem "
	cookieBack   = "GET " + browserCheckPath + "cookie 204"
	cookieLost   = "GET " + browserCheckPath + "cookie 409"
	checkPassed  = "POST " + browserCheckPath + "passed 204"
	appPageShown = "GET /index.html 200"
)

// TestBrowserCheck opens an app in real browsers.
func TestBrowserCheck(t *testing.T) {
	for name := range browsers {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			findBrowser(t, name)
			for what, ips := range map[string][]string{"both addresses": {"127.0.0.1", "::1"}, "IPv6 only": {"::1"}} {
				t.Run(what, func(t *testing.T) {
					a := startLocalApp(t)
					f := forward(t, a.publicPort, a.appPort, nil, ips...)
					openBrowser(t, name, a.launch(t))
					f.waitFor(t, appPageShown, 1)
					got := f.answers()
					last := -1
					// The cookie is there before and after the reload.
					for _, step := range []string{redeemPath + "428", cookieBack, cookieBack, checkPassed, redeemPath + "200", appPageShown} {
						next := slices.Index(got[last+1:], step)
						if next < 0 {
							t.Fatalf("no %q in its place in %v", step, got)
						}
						last += 1 + next
					}
				})
			}
			t.Run("start page", func(t *testing.T) {
				a := startLocalApp(t)
				f := forward(t, a.publicPort, a.appPort, nil, "127.0.0.1", "::1")
				openBrowser(t, name, a.base+browserCheckPath)
				f.waitFor(t, checkPassed, 1)
			})
			t.Run("result for the caller", func(t *testing.T) {
				a := startLocalApp(t)
				forward(t, a.publicPort, a.appPort, nil, "127.0.0.1", "::1")
				id, page := a.beginCheck(t)
				openBrowser(t, name, page)
				a.waitForResult(t, id, "BROWSER_CHECK_STATE_PASSED")
			})
			t.Run("failure for the caller", func(t *testing.T) {
				a := startLocalApp(t)
				forward(t, a.publicPort, a.appPort, func(r *http.Response) { r.Header.Del("Set-Cookie") }, "127.0.0.1", "::1")
				id, page := a.beginCheck(t)
				openBrowser(t, name, page)
				a.waitForResult(t, id, "BROWSER_CHECK_STATE_FAILED", "cookie_dropped")
			})
			// Safari on macOS 26 loads the pages but drops such cookies.
			t.Run("cookie dropped", func(t *testing.T) {
				a := startLocalApp(t)
				f := forward(t, a.publicPort, a.appPort, func(r *http.Response) { r.Header.Del("Set-Cookie") }, "127.0.0.1", "::1")
				openBrowser(t, name, a.launch(t))
				f.waitFor(t, cookieLost, 1)
				time.Sleep(2 * time.Second) // it must not go on
				for _, got := range f.answers() {
					if got == checkPassed || got == redeemPath+"200" || strings.HasPrefix(got, "GET /index.html") {
						t.Errorf("after the check failed, the browser got %q", got)
					}
				}
			})
		})
	}
}
