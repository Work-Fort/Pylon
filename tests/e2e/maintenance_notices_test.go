// SPDX-License-Identifier: Apache-2.0
package e2e

import (
	"encoding/base64"
	"net/http"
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
