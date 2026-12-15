// SPDX-License-Identifier: Apache-2.0
package harness

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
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
}

// StartDaemon builds a config file, starts the OIDC stub (unless overridden),
// and launches the pylon daemon binary as a subprocess. It waits for the
// daemon to accept TCP connections before returning.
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
		"daemon",
		"--bind", host,
		"--port", portStr,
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

	stderrFile, err := os.CreateTemp("", "pylon-e2e-stderr-*")
	if err != nil {
		os.RemoveAll(xdgDir)
		stopStub()
		return nil, fmt.Errorf("create stderr temp file: %w", err)
	}

	cmd := exec.Command(binary, args...)
	cmd.Env = append(os.Environ(),
		"XDG_CONFIG_HOME="+filepath.Join(xdgDir, "config"),
		"XDG_STATE_HOME="+filepath.Join(xdgDir, "state"),
	)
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
		os.RemoveAll(xdgDir)
		stopStub()
		return nil, fmt.Errorf("start daemon: %w", err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			conn.Close()
			return &Daemon{
				cmd:        cmd,
				addr:       addr,
				xdgDir:     xdgDir,
				stderrFile: stderrFile,
				stub:       stub,
				issuerURL:  issuerURL,
			}, nil
		}
		time.Sleep(50 * time.Millisecond)
	}

	pgid := cmd.Process.Pid
	_ = syscall.Kill(-pgid, syscall.SIGKILL)
	cmd.Wait()
	stderrFile.Close()
	os.Remove(stderrFile.Name())
	os.RemoveAll(xdgDir)
	stopStub()
	return nil, fmt.Errorf("daemon did not become ready on %s", addr)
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
	if d.cmd.Process == nil {
		var stderrBytes []byte
		if d.stderrFile != nil {
			stderrBytes, _ = os.ReadFile(d.stderrFile.Name())
			d.stderrFile.Close()
			os.Remove(d.stderrFile.Name())
		}
		return stderrBytes, nil
	}
	pgid := d.cmd.Process.Pid
	_ = syscall.Kill(-pgid, syscall.SIGTERM)
	done := make(chan error, 1)
	go func() { done <- d.cmd.Wait() }()
	var waitErr error
	select {
	case waitErr = <-done:
	case <-time.After(5 * time.Second):
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		<-done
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

// FreePort returns a free TCP address on localhost.
func FreePort() (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr, nil
}
