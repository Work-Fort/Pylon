// SPDX-License-Identifier: Apache-2.0
package harness

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/Work-Fort/Pylon/internal/testport"
)

// --- Daemon ---

// ServiceTarget configures a service URL, optional probe URL, health path, and fallback name.
type ServiceTarget struct {
	URL        string
	ProbeURL   string
	HealthPath string
	Name       string
}

type daemonConfig struct {
	targets            []ServiceTarget
	pollInterval       string
	fortName           string
	audiences          string
	scopes             string
	jwksCacheFile      string
	oidcIssuerOverride string
	localAuth          bool
	unhealthyStart     bool
	extraArgs          []string
}

// DaemonOption configures the daemon process.
type DaemonOption func(*daemonConfig)

// WithServices configures service URLs to write into the config file.
func WithServices(urls []string) DaemonOption {
	return func(c *daemonConfig) {
		c.targets = make([]ServiceTarget, len(urls))
		for i, u := range urls {
			c.targets[i] = ServiceTarget{URL: u}
		}
	}
}

// WithServiceTargets configures service URLs and optional separate probe URLs.
func WithServiceTargets(targets []ServiceTarget) DaemonOption {
	return func(c *daemonConfig) {
		c.targets = append([]ServiceTarget(nil), targets...)
	}
}

// WithPollInterval configures the poll interval flag.
func WithPollInterval(d string) DaemonOption {
	return func(c *daemonConfig) { c.pollInterval = d }
}

// WithFortName configures the --fort-name flag.
func WithFortName(name string) DaemonOption {
	return func(c *daemonConfig) { c.fortName = name }
}

// WithAudiences configures the --oidc-audiences flag.
func WithAudiences(auds string) DaemonOption {
	return func(c *daemonConfig) { c.audiences = auds }
}

// WithScopes configures the --oidc-scopes flag.
func WithScopes(scopes string) DaemonOption {
	return func(c *daemonConfig) { c.scopes = scopes }
}

// WithJWKSCacheFile configures the --jwks-cache-file flag.
func WithJWKSCacheFile(path string) DaemonOption {
	return func(c *daemonConfig) { c.jwksCacheFile = path }
}

// WithOIDCIssuerOverride overrides the OIDC issuer URL (skipping starting a new stub).
func WithOIDCIssuerOverride(issuerURL string) DaemonOption {
	return func(c *daemonConfig) { c.oidcIssuerOverride = issuerURL }
}

// WithLocalAuth starts the daemon with --local-auth instead of an OIDC stub.
func WithLocalAuth() DaemonOption {
	return func(c *daemonConfig) { c.localAuth = true }
}

// WithUnhealthyStart also takes a daemon as started that reports itself
// unhealthy or degraded.
func WithUnhealthyStart() DaemonOption {
	return func(c *daemonConfig) { c.unhealthyStart = true }
}

// WithArgs appends raw daemon flags.
func WithArgs(args ...string) DaemonOption {
	return func(c *daemonConfig) { c.extraArgs = append(c.extraArgs, args...) }
}

// Daemon wraps a running pylon daemon process.
type Daemon struct {
	cmd        *exec.Cmd
	addr       string
	xdgDir     string
	stderrFile *os.File // *os.File (not bytes.Buffer) — see hardening notes
	stub       *OIDCStub
	issuerURL  string
	exited     chan struct{} // closed once cmd.Wait returns
	waitErr    error         // valid after exited is closed
}

// StartDaemon builds a config file, starts the OIDC stub (unless overridden),
// and launches the pylon daemon binary as a subprocess. It waits until the
// daemon answers GET /v1/health with Pylon's health JSON, and fails fast
// with the daemon's output if the process exits first.
//
// Pass an address with port 0 (e.g. "127.0.0.1:0") to let the harness pick
// the port; it then retries with a fresh port if the daemon loses a bind
// race. Use Daemon.Addr for the chosen address.
func StartDaemon(binary, addr string, opts ...DaemonOption) (*Daemon, error) {
	cfg := &daemonConfig{
		pollInterval: "10s",
	}
	for _, o := range opts {
		o(cfg)
	}

	var stub *OIDCStub
	issuerURL := cfg.oidcIssuerOverride
	if issuerURL == "" && !cfg.localAuth {
		stub = StartOIDCStub()
		issuerURL = stub.IssuerURL()
	}

	stopStub := func() {
		if stub != nil {
			stub.Stop()
		}
	}

	xdgDir, err := os.MkdirTemp("", "pylon-e2e-*")
	if err != nil {
		stopStub()
		return nil, fmt.Errorf("create temp dir: %w", err)
	}

	// Write config.yaml with service targets into the temp config dir.
	configDir := filepath.Join(xdgDir, "config", "pylon")
	if err := os.MkdirAll(configDir, 0755); err != nil {
		os.RemoveAll(xdgDir)
		stopStub()
		return nil, fmt.Errorf("create config dir: %w", err)
	}

	if len(cfg.targets) > 0 {
		var buf bytes.Buffer
		buf.WriteString("services:\n")
		for _, t := range cfg.targets {
			buf.WriteString(fmt.Sprintf("  - url: %q\n", t.URL))
			if t.ProbeURL != "" {
				buf.WriteString(fmt.Sprintf("    probe_url: %q\n", t.ProbeURL))
			}
			if t.HealthPath != "" {
				buf.WriteString(fmt.Sprintf("    health_path: %q\n", t.HealthPath))
			}
			if t.Name != "" {
				buf.WriteString(fmt.Sprintf("    name: %q\n", t.Name))
			}
		}
		configPath := filepath.Join(configDir, "config.yaml")
		if err := os.WriteFile(configPath, buf.Bytes(), 0644); err != nil {
			os.RemoveAll(xdgDir)
			stopStub()
			return nil, fmt.Errorf("write config: %w", err)
		}
	}

	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		os.RemoveAll(xdgDir)
		stopStub()
		return nil, fmt.Errorf("parse addr %q: %w", addr, err)
	}

	args := []string{
		"--log-level", "disabled",
		"--poll-interval", cfg.pollInterval,
	}
	if cfg.localAuth {
		args = append(args, "--local-auth")
	} else {
		args = append(args, "--oidc-issuer", issuerURL, "--oidc-client-id", defaultClientID)
	}
	if cfg.fortName != "" {
		args = append(args, "--fort-name", cfg.fortName)
	}
	if cfg.audiences != "" {
		args = append(args, "--oidc-audiences", cfg.audiences)
	}
	if cfg.scopes != "" {
		args = append(args, "--oidc-scopes", cfg.scopes)
	}
	if cfg.jwksCacheFile != "" {
		args = append(args, "--jwks-cache-file", cfg.jwksCacheFile)
	}

	args = append(args, cfg.extraArgs...)

	cleanup := func() {
		os.RemoveAll(xdgDir)
		stopStub()
	}

	env := append(os.Environ(),
		"XDG_CONFIG_HOME="+filepath.Join(xdgDir, "config"),
		"XDG_STATE_HOME="+filepath.Join(xdgDir, "state"),
	)

	// Port "0" means the harness picks the port itself and may retry
	// with a fresh one if another listener grabbed it between
	// FreePort and the daemon's bind. A caller-chosen port is used
	// as-is (the caller may have baked it into state, e.g. a DB).
	autoPort := portStr == "0"
	attempts := 1
	if autoPort {
		attempts = maxStartAttempts
	}

	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		launchAddr := addr
		if autoPort {
			picked, err := FreePort()
			if err != nil {
				cleanup()
				return nil, fmt.Errorf("pick free port: %w", err)
			}
			launchAddr = picked
		}
		_, launchPort, _ := net.SplitHostPort(launchAddr)
		launchArgs := append([]string{"--bind", host, "--port", launchPort}, args...)

		d, bindConflict, err := launch(binary, launchArgs, env, launchAddr, cfg.unhealthyStart)
		if err == nil {
			d.xdgDir = xdgDir
			d.stub = stub
			d.issuerURL = issuerURL
			return d, nil
		}
		lastErr = err
		if !bindConflict {
			break
		}
	}
	cleanup()
	return nil, lastErr
}

// maxStartAttempts bounds port-conflict retries when StartDaemon is
// asked to pick its own port.
const maxStartAttempts = 5

// readyTimeout bounds how long launch waits for /v1/health.
const readyTimeout = 30 * time.Second

// launch starts one daemon process and waits until it answers
// GET /v1/health with Pylon's JSON body. It fails fast (returning the
// daemon's output) if the process exits first; bindConflict reports
// whether that exit was caused by the address already being in use.
func launch(binary string, args, env []string, addr string, unhealthy bool) (d *Daemon, bindConflict bool, err error) {
	stderrFile, err := os.CreateTemp("", "pylon-e2e-stderr-*")
	if err != nil {
		return nil, false, fmt.Errorf("create stderr temp file: %w", err)
	}

	cmd := exec.Command(binary, append([]string{"daemon"}, args...)...)
	cmd.Env = env
	// *os.File (not io.MultiWriter) so exec.Cmd does not create a
	// copy goroutine; Setpgid puts the daemon and any descendants
	// in a fresh process group; WaitDelay force-closes any inherited
	// fds after the daemon exits. See the orphan-process hardening
	// section of go-service-architecture.
	cmd.Stdout = stderrFile
	cmd.Stderr = stderrFile
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = 10 * time.Second

	if err := cmd.Start(); err != nil {
		stderrFile.Close()
		os.Remove(stderrFile.Name())
		return nil, false, fmt.Errorf("start daemon: %w", err)
	}

	d = &Daemon{
		cmd:        cmd,
		addr:       addr,
		stderrFile: stderrFile,
		exited:     make(chan struct{}),
	}
	// Single owner of cmd.Wait: lets readiness detect an early exit
	// and Stop wait with a timeout without racing a second Wait.
	go func() {
		d.waitErr = cmd.Wait()
		close(d.exited)
	}()

	discard := func() []byte {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		<-d.exited
		out, _ := os.ReadFile(stderrFile.Name())
		stderrFile.Close()
		os.Remove(stderrFile.Name())
		return out
	}

	client := &http.Client{Timeout: 500 * time.Millisecond}
	healthURL := "http://" + addr + "/v1/health"
	var lastProbe string
	deadline := time.Now().Add(readyTimeout)
	for time.Now().Before(deadline) {
		select {
		case <-d.exited:
			out := discard()
			return nil, bytes.Contains(out, []byte("address already in use")),
				fmt.Errorf("daemon exited before becoming ready on %s (%v); output:\n%s", addr, d.waitErr, out)
		default:
		}

		probeErr := probeHealth(client, healthURL, unhealthy)
		if probeErr == nil {
			// Re-check the process: a healthy answer from a daemon that
			// has since died (or never bound) is not ours.
			select {
			case <-d.exited:
				continue // reported by the exit branch above
			default:
				return d, false, nil
			}
		}
		lastProbe = probeErr.Error()
		time.Sleep(50 * time.Millisecond)
	}

	out := discard()
	return nil, false, fmt.Errorf("daemon did not become ready on %s within %s (last probe: %s); output:\n%s",
		addr, readyTimeout, lastProbe, out)
}

// probeHealth requires GET /v1/health to answer 200 with Pylon's own
// health JSON, so an unrelated listener on the same port never passes. With
// unhealthy, any status of that JSON will do.
func probeHealth(client *http.Client, url string, unhealthy bool) error {
	resp, err := client.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK && !unhealthy {
		return fmt.Errorf("GET /v1/health = %d: %s", resp.StatusCode, bytes.TrimSpace(body))
	}
	var h struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(body, &h); err != nil || h.Status != "healthy" && (!unhealthy || h.Status != "degraded" && h.Status != "unhealthy") {
		return fmt.Errorf("GET /v1/health returned non-Pylon body: %s", bytes.TrimSpace(body))
	}
	return nil
}

// Addr returns the daemon's listen address.
func (d *Daemon) Addr() string { return d.addr }

// XDGDir returns the temporary XDG directory.
func (d *Daemon) XDGDir() string { return d.xdgDir }

// IssuerURL returns the OIDC issuer URL configured for this daemon.
func (d *Daemon) IssuerURL() string { return d.issuerURL }

// ClientID returns the OIDC client ID configured for this daemon.
func (d *Daemon) ClientID() string { return defaultClientID }

// StopIdP shuts down the OIDC stub server early (to simulate an IdP outage).
func (d *Daemon) StopIdP() {
	if d.stub != nil {
		d.stub.Stop()
	}
}

// SignJWT creates a signed OIDC JWT valid for this daemon's OIDC stub.
func (d *Daemon) SignJWT(sub, username, displayName string) string {
	return d.stub.SignJWT(sub, username, displayName)
}

// SignJWTWithOptions creates a signed OIDC JWT with custom issuer and audience claims.
func (d *Daemon) SignJWTWithOptions(sub, iss string, aud []string, username, displayName string) string {
	return d.stub.SignJWTWithOptions(sub, iss, aud, username, displayName)
}

// SignJWTExpiring is SignJWT with a chosen expiry.
func (d *Daemon) SignJWTExpiring(sub, username string, expiry time.Time) string {
	return d.stub.signJWT(sub, d.stub.IssuerURL(), []string{defaultClientID}, username, "", expiry)
}

// StopFatal stops the daemon and fails the test if a data race was
// detected.
func (d *Daemon) StopFatal(t testing.TB) {
	t.Helper()
	stderrBytes, err := d.Stop()
	if err != nil {
		t.Logf("daemon stop: %v", err)
	}
	if bytes.Contains(stderrBytes, []byte("DATA RACE")) {
		t.Fatalf("data race detected in daemon stderr:\n%s", stderrBytes)
	}
}

// Stop gracefully stops the daemon, OIDC stub, and cleans up the
// temp directory. Sends SIGTERM to the daemon's process group, waits
// up to 5s, then SIGKILLs the group. Returns the captured
// stdout+stderr bytes (read after cmd.Wait so teardown writes are
// included) alongside the wait error.
func (d *Daemon) Stop() ([]byte, error) {
	if d.stub != nil {
		d.stub.Stop()
	}
	pgid := d.cmd.Process.Pid
	_ = syscall.Kill(-pgid, syscall.SIGTERM)
	var waitErr error
	select {
	case <-d.exited:
		waitErr = d.waitErr
	case <-time.After(5 * time.Second):
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		<-d.exited
		waitErr = fmt.Errorf("daemon did not exit after SIGTERM")
	}
	var stderrBytes []byte
	if d.stderrFile != nil {
		stderrBytes, _ = os.ReadFile(d.stderrFile.Name())
		d.stderrFile.Close()
		os.Remove(d.stderrFile.Name())
	}
	os.RemoveAll(d.xdgDir)
	return stderrBytes, waitErr
}

// --- Helpers ---

// FreePort returns an address on localhost with a port that was free when
// checked and that the kernel gives to nobody else; see testport.
func FreePort() (string, error) {
	port, err := testport.Pick()
	if err != nil {
		return "", err
	}
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), nil
}
