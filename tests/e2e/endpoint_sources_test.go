// SPDX-License-Identifier: Apache-2.0
package e2e

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Work-Fort/Pylon/tests/e2e/harness"
)

// A certificate in --endpoint-sources manages the endpoints of its source
// without any role, and can do nothing else.
func TestEndpointSources_CertificateOwnsOnlyItsSource(t *testing.T) {
	ca, dir := newCA(t), t.TempDir()
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	serverCert, serverKey := ca.issue(t, x509.ExtKeyUsageServerAuth, "localhost")
	nexusCert, nexusKey := ca.issue(t, x509.ExtKeyUsageClientAuth, "pylon.agents.example.com")
	caFile, mtlsAddr := write("ca.crt", ca.pem), freeAddr(t)

	// Nobody answers at --nexus-urls: it only turns the webhook on.
	d := startDaemon(t, harness.WithArgs(
		"--bootstrap-admin", "root",
		"--mtls-addr", mtlsAddr, "--mtls-cert", write("server.crt", serverCert), "--mtls-key", write("server.key", serverKey),
		"--mtls-ca-cert", caFile, "--mtls-san-suffix", ".agents.example.com",
		"--endpoint-sources", "service-starport=starport, nexus-a=nexus",
		"--nexus-urls", "https://"+freeAddr(t), "--nexus-ca-cert", caFile,
		"--nexus-cert", write("nexus.crt", nexusCert), "--nexus-key", write("nexus.key", nexusKey),
		"--nexus-webhook-secret-file", write("secret", []byte("whsec_"+base64.StdEncoding.EncodeToString([]byte("a test secret, not a real one")))),
	))
	defer d.StopFatal(t)
	public, secure := "http://"+d.Addr(), "https://"+mtlsAddr
	root := d.SignJWT("1", "root", "Root")
	starport, nexus, other := ca.client(t, "service-starport.agents.example.com"), ca.client(t, "nexus-a.agents.example.com"), ca.client(t, "ci.agents.example.com")

	entry := func(source string) string {
		return `{"endpoint":{"source":"` + source + `","source_ref":"ref","name":"web","project_id":"prj","protocol":"ROUTE_PROTOCOL_HTTP","address":{"host":"127.0.0.1","port":8080},"state":"ENDPOINT_STATE_AVAILABLE"}}`
	}
	type endpoint struct {
		ID       string `json:"endpoint_id"`
		Source   string
		Revision json.Number
		Address  struct{ Port int }
	}
	parse := func(body []byte) endpoint {
		t.Helper()
		var out struct{ Endpoint endpoint }
		if err := json.Unmarshal(body, &out); err != nil || out.Endpoint.ID == "" {
			t.Fatalf("endpoint: %v %s", err, body)
		}
		return out.Endpoint
	}
	patch := func(e endpoint, port int) string {
		return fmt.Sprintf(`{"endpoint":{"protocol":"ROUTE_PROTOCOL_HTTP","address":{"host":"127.0.0.1","port":%d},"state":"ENDPOINT_STATE_AVAILABLE"},"base_revision":%s}`, port, e.Revision)
	}

	own := parse(call(t, starport, "", "POST", secure+"/v1/endpoints", entry("starport"), http.StatusCreated))
	if own.Source != "starport" {
		t.Errorf("created with source %q", own.Source)
	}
	ownURL := secure + "/v1/endpoints/" + own.ID
	if got := parse(call(t, starport, "", "GET", ownURL, "", http.StatusOK)); got != own {
		t.Errorf("read %+v, want %+v", got, own)
	}
	if got := parse(call(t, starport, "", "PATCH", ownURL, patch(own, 8081), http.StatusOK)); got.Address.Port != 8081 {
		t.Errorf("changed to %+v", got)
	}

	// Entries of the other sources.
	theirs := []endpoint{
		parse(call(t, nexus, "", "POST", secure+"/v1/endpoints", entry("nexus"), http.StatusCreated)),
		parse(call(t, http.DefaultClient, root, "POST", public+"/v1/endpoints", entry("operator"), http.StatusCreated)),
	}
	for _, e := range theirs {
		call(t, starport, "", "POST", secure+"/v1/endpoints", entry(e.Source), http.StatusForbidden)
		// It isn't in their project, so it can't tell that they exist.
		url := secure + "/v1/endpoints/" + e.ID
		call(t, starport, "", "GET", url, "", http.StatusNotFound)
		call(t, starport, "", "PATCH", url, patch(e, 8081), http.StatusNotFound)
		call(t, starport, "", "DELETE", url, "", http.StatusNotFound)
	}
	if out := string(call(t, starport, "", "GET", secure+"/v1/endpoints", "", http.StatusOK)); !strings.Contains(out, own.ID) ||
		strings.Contains(out, theirs[0].ID) || strings.Contains(out, theirs[1].ID) {
		t.Errorf("listed %s", out)
	}

	// Only the certificate, on the mTLS listener, stands for the source.
	call(t, other, "", "POST", secure+"/v1/endpoints", entry("starport"), http.StatusForbidden)
	call(t, nexus, "", "POST", secure+"/v1/endpoints", entry("starport"), http.StatusForbidden)
	call(t, http.DefaultClient, d.SignJWT("2", "service-starport", "Not Starport"), "POST", public+"/v1/endpoints", entry("starport"), http.StatusForbidden)

	// Nexus gets as far as the signature check.
	call(t, starport, "", "POST", secure+"/v1/webhooks/nexus", `{}`, http.StatusForbidden)
	call(t, nexus, "", "POST", secure+"/v1/webhooks/nexus", `{}`, http.StatusUnauthorized)

	for _, r := range []struct{ method, path, body string }{
		{"PUT", "/v1/endpoints/" + own.ID + "/disabled", `{"disabled":true}`},
		{"POST", "/api/admin/endpoints", `{"id":"ep","project_id":"prj","url":"http://127.0.0.1:8080"}`},
		{"POST", "/v1/routes", `{"route":{"project_id":"prj","listener":{"protocol":"ROUTE_PROTOCOL_HTTP","port":18080,"match":{"host":"app.test"}},` +
			`"upstream":{"service_endpoint":{"endpoint_id":"` + own.ID + `"}},"access":{"mode":"ROUTE_ACCESS_MODE_AUTHENTICATED"}}}`},
		{"GET", "/v1/network-policies", ""},
		{"GET", "/api/admin/services", ""},
		{"GET", "/api/admin/settings", ""},
		{"PATCH", "/api/admin/settings", `{"fort_name":"starport"}`},
		{"GET", "/api/admin/policy/grants", ""},
		{"POST", "/api/admin/policy/grants", `{"principal_type":"mtls","principal":"service-starport","role":"operator"}`},
	} {
		call(t, starport, "", r.method, secure+r.path, r.body, http.StatusForbidden)
	}

	call(t, starport, "", "DELETE", ownURL, "", http.StatusOK)
	call(t, starport, "", "GET", ownURL, "", http.StatusNotFound)
}
