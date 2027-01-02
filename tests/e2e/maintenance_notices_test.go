// SPDX-License-Identifier: Apache-2.0
package e2e

import (
	"crypto/x509"
	"encoding/base64"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Work-Fort/Pylon/internal/noticetest"
	"github.com/Work-Fort/Pylon/tests/e2e/harness"
)

// The daemon takes the trusted keys from flags or the environment, and refuses
// a revision that it revoked before a restart with another key.
func TestMaintenanceNotices(t *testing.T) {
	old, replacement := noticetest.NewSigner(t, "k1", "example-operations"), noticetest.NewSigner(t, "k2", "example-operations")
	keys := func(s noticetest.Signer) string {
		return s.KeyID + "|" + s.Issuer + "|" + base64.StdEncoding.EncodeToString(s.PublicKey)
	}
	args := []string{"--db-path", filepath.Join(t.TempDir(), "pylon.db"), "--bootstrap-admin", "root"}
	const put, list = "/api/admin/maintenance-notices/rollout", "/api/maintenance-notices"
	first := old.Body(t, noticetest.Publish("rollout", 1))

	d := startDaemon(t, harness.WithArgs(args...))
	call(t, http.DefaultClient, d.SignJWT("1", "root", "Root"), "PUT", "http://"+d.Addr()+put, first, http.StatusNotFound)
	if out, err := d.Stop(); err != nil {
		t.Fatalf("stop: %v\n%s", err, out)
	}

	d = startDaemon(t, harness.WithArgs(append(args, "--maintenance-notice-fort-id", noticetest.FortID, "--maintenance-notice-keys", keys(old))...))
	base, token := "http://"+d.Addr(), d.SignJWT("1", "root", "Root")
	call(t, http.DefaultClient, token, "PUT", base+put, first, http.StatusOK)
	if got := string(call(t, http.DefaultClient, token, "GET", base+list, "", http.StatusOK)); !strings.Contains(got, "Planned update") {
		t.Errorf("published, but listed %s", got)
	}
	call(t, http.DefaultClient, token, "PUT", base+put, old.Body(t, noticetest.Revoke("rollout", 2)), http.StatusOK)
	if out, err := d.Stop(); err != nil {
		t.Fatalf("stop: %v\n%s", err, out)
	}

	t.Setenv("PYLON_MAINTENANCE_NOTICE_FORT_ID", noticetest.FortID)
	t.Setenv("PYLON_MAINTENANCE_NOTICE_KEYS", keys(old)+","+keys(replacement))
	d = startDaemon(t, harness.WithArgs(args...))
	base, token = "http://"+d.Addr(), d.SignJWT("1", "root", "Root")
	call(t, http.DefaultClient, token, "PUT", base+put, first, http.StatusConflict)
	if got := string(call(t, http.DefaultClient, token, "GET", base+list, "", http.StatusOK)); got != "{}" {
		t.Errorf("revoked, but listed %s", got)
	}
	call(t, http.DefaultClient, token, "PUT", base+put, replacement.Body(t, noticetest.Publish("rollout", 3)), http.StatusOK)
}

// A sender of the startup configuration sends from the first start on, whatever
// the policy in the database says.
func TestMaintenanceNoticeSenders(t *testing.T) {
	signer, ca, dir := noticetest.NewSigner(t, "k1", "example-operations"), newCA(t), t.TempDir()
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	serverCert, serverKey := ca.issue(t, x509.ExtKeyUsageServerAuth, "localhost")
	mtlsAddr := freeAddr(t)
	t.Setenv("PYLON_MAINTENANCE_NOTICE_SENDERS", "mtls:connector")
	d := startDaemon(t, harness.WithArgs(
		"--db-path", filepath.Join(dir, "pylon.db"), "--bootstrap-admin", "root",
		"--maintenance-notice-fort-id", noticetest.FortID,
		"--maintenance-notice-keys", signer.KeyID+"|"+signer.Issuer+"|"+base64.StdEncoding.EncodeToString(signer.PublicKey),
		"--mtls-addr", mtlsAddr, "--mtls-cert", write("server.crt", serverCert), "--mtls-key", write("server.key", serverKey),
		"--mtls-ca-cert", write("ca.crt", ca.pem), "--mtls-san-suffix", ".agents.example.com",
	))
	defer d.StopFatal(t)
	public, secure := "http://"+d.Addr(), "https://"+mtlsAddr
	root, sender, other := d.SignJWT("1", "root", "Root"), ca.client(t, "connector.agents.example.com"), ca.client(t, "flow.agents.example.com")
	const put, list = "/api/admin/maintenance-notices/rollout", "/api/maintenance-notices"
	notice := signer.Body(t, noticetest.Publish("rollout", 1))

	call(t, http.DefaultClient, "", "PUT", public+put, notice, http.StatusUnauthorized)
	call(t, http.DefaultClient, d.SignJWT("2", "connector", "Connector"), "PUT", public+put, notice, http.StatusForbidden)
	call(t, other, "", "PUT", secure+put, notice, http.StatusForbidden)
	call(t, sender, "", "PUT", secure+put, notice, http.StatusOK)
	if got := string(call(t, other, "", "GET", secure+list, "", http.StatusOK)); !strings.Contains(got, "Planned update") {
		t.Errorf("published, but listed %s", got)
	}
	call(t, http.DefaultClient, root, "POST", public+"/api/admin/policy/grants",
		`{"principal_type":"mtls","principal":"connector","role":"super_admin"}`, http.StatusCreated)
	for _, path := range []string{"/api/services", list, "/api/admin/services", "/v1/routes"} {
		call(t, sender, "", "GET", secure+path, "", http.StatusForbidden)
	}
	call(t, sender, "", "PUT", secure+put, signer.Body(t, noticetest.Revoke("rollout", 2)), http.StatusOK)
}
