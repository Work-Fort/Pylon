// SPDX-License-Identifier: Apache-2.0
package e2e

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Pylon/internal/renewaltest"
	"github.com/Work-Fort/Pylon/tests/e2e/harness"
)

func manifestService(t *testing.T, name string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{"name": name, "label": name, "route": "/" + name})
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func freeAddr(t *testing.T) string {
	t.Helper()
	addr, err := harness.FreePort()
	if err != nil {
		t.Fatal(err)
	}
	return addr
}

func startDaemon(t *testing.T, opts ...harness.DaemonOption) *harness.Daemon {
	t.Helper()
	d, err := harness.StartDaemon(pylonBin, "127.0.0.1:0", opts...)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// setPublicURL tells Pylon its own address, as the super admin root.
func setPublicURL(t *testing.T, d *harness.Daemon, url string) {
	t.Helper()
	call(t, http.DefaultClient, d.SignJWT("1", "root", "Root"), "PATCH", "http://"+d.Addr()+"/api/admin/settings",
		`{"public_url":"`+url+`"}`, http.StatusOK)
}

func call(t *testing.T, hc *http.Client, token, method, url, body string, want int) []byte {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != want {
		t.Fatalf("%s %s = %d, want %d; body: %s", method, url, resp.StatusCode, want, out)
	}
	return out
}

// waitServices polls /api/services until it lists exactly names, all connected.
func waitServices(t *testing.T, hc *http.Client, token, base string, names ...string) {
	t.Helper()
	var last []byte
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		last = call(t, hc, token, "GET", base+"/api/services", "", http.StatusOK)
		var body struct {
			Services []struct {
				Name      string `json:"name"`
				Connected bool   `json:"connected"`
			} `json:"services"`
		}
		if err := json.Unmarshal(last, &body); err != nil {
			t.Fatal(err)
		}
		got := []string{}
		for _, s := range body.Services {
			if s.Connected {
				got = append(got, s.Name)
			}
		}
		if len(body.Services) == len(names) && strings.Join(got, ",") == strings.Join(names, ",") {
			return
		}
	}
	t.Fatalf("services never became %v; last: %s", names, last)
}

func recordIDs(t *testing.T, hc *http.Client, token, base string) []string {
	t.Helper()
	var body struct {
		Services []struct {
			ID string `json:"id"`
		} `json:"services"`
	}
	if err := json.Unmarshal(call(t, hc, token, "GET", base+"/api/admin/services", "", http.StatusOK), &body); err != nil {
		t.Fatal(err)
	}
	ids := []string{}
	for _, s := range body.Services {
		ids = append(ids, s.ID)
	}
	return ids
}

func TestAdmin_SeedLiveChangesAndRestart(t *testing.T) {
	db := filepath.Join(t.TempDir(), "state", "pylon.db")
	// Seed from the PYLON_SERVICES environment variable.
	t.Setenv("PYLON_SERVICES", manifestService(t, "seeded"))
	opts := []harness.DaemonOption{
		harness.WithArgs("--db-path", db, "--bootstrap-admin", "root"),
		harness.WithFortName("first"),
		harness.WithPollInterval("1h"), // only mutations trigger a poll
	}
	d := startDaemon(t, opts...)
	base, token := "http://"+d.Addr(), d.SignJWT("1", "root", "Root")
	hc := http.DefaultClient

	waitServices(t, hc, token, base, "seeded")
	call(t, hc, token, "POST", base+"/api/admin/services",
		`{"url":"`+manifestService(t, "added")+`"}`, http.StatusCreated)
	waitServices(t, hc, token, base, "seeded", "added")
	for _, id := range recordIDs(t, hc, token, base) {
		call(t, hc, token, "DELETE", base+"/api/admin/services/"+id, "", http.StatusNoContent)
	}
	waitServices(t, hc, token, base)
	call(t, hc, token, "PATCH", base+"/api/admin/settings", `{"fort_name":"second"}`, http.StatusOK)
	d.StopFatal(t)

	d = startDaemon(t, opts...)
	defer d.StopFatal(t)
	base, token = "http://"+d.Addr(), d.SignJWT("1", "root", "Root")
	if ids := recordIDs(t, hc, token, base); len(ids) != 0 {
		t.Fatalf("services re-seeded after restart: %v", ids)
	}
	if out := call(t, hc, "", "GET", base+"/api/discovery", "", http.StatusOK); !strings.Contains(string(out), `"fort":"second"`) {
		t.Fatalf("discovery = %s, want persisted fort name", out)
	}
}

func TestAdmin_BootstrapAdminsAreImportedOnce(t *testing.T) {
	db := filepath.Join(t.TempDir(), "pylon.db")
	hc := http.DefaultClient
	d := startDaemon(t, harness.WithArgs("--db-path", db, "--bootstrap-admin", "root"))
	call(t, hc, d.SignJWT("1", "root", "Root"), "GET", "http://"+d.Addr()+"/api/admin/policy/grants", "", http.StatusOK)
	d.StopFatal(t)

	d = startDaemon(t, harness.WithArgs("--db-path", db, "--bootstrap-admin", "mallory"))
	defer d.StopFatal(t)
	grants := "http://" + d.Addr() + "/api/admin/policy/grants"
	root := d.SignJWT("1", "root", "Root")
	call(t, hc, d.SignJWT("2", "mallory", "Mallory"), "GET", grants, "", http.StatusForbidden)
	var body struct {
		Grants []struct {
			ID   string `json:"id"`
			Role string `json:"role"`
		} `json:"grants"`
	}
	if err := json.Unmarshal(call(t, hc, root, "GET", grants, "", http.StatusOK), &body); err != nil {
		t.Fatal(err)
	}
	supers := 0
	for _, g := range body.Grants {
		if g.Role == "super_admin" {
			supers++
			call(t, hc, root, "DELETE", grants+"/"+g.ID, "", http.StatusConflict)
		}
	}
	if supers != 1 {
		t.Errorf("%d super_admin grants, want 1", supers)
	}
}

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newCA(t *testing.T) testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return testCA{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func (ca testCA) issue(t *testing.T, usage x509.ExtKeyUsage, sans ...string) (certPEM, keyPEM []byte) {
	t.Helper()
	return ca.issueTo(t, "", usage, sans...)
}

// issueTo is issue with a common name.
func (ca testCA) issueTo(t *testing.T, commonName string, usage x509.ExtKeyUsage, sans ...string) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: commonName},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
		DNSNames: sans, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func (ca testCA) client(t *testing.T, sans ...string) *http.Client {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	cfg := &tls.Config{RootCAs: pool}
	if len(sans) > 0 {
		certPEM, keyPEM := ca.issue(t, x509.ExtKeyUsageClientAuth, sans...)
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			t.Fatal(err)
		}
		cfg.Certificates = []tls.Certificate{pair}
	}
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg}}
}

func TestAdmin_MTLSListener(t *testing.T) {
	ca := newCA(t)
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	serverCert, serverKey := ca.issue(t, x509.ExtKeyUsageServerAuth, "localhost")
	mtlsAddr := freeAddr(t)

	// The alias spellings used by sibling daemons must work.
	d := startDaemon(t, harness.WithArgs(
		"--db", filepath.Join(dir, "pylon.db"),
		"--bootstrap-admin", "root",
		"--mtls-addr", mtlsAddr,
		"--mtls-cert", write("server.crt", serverCert),
		"--mtls-key", write("server.key", serverKey),
		"--mtls-client-ca", write("ca.crt", ca.pem),
		"--mtls-san-suffix", ".agents.example.com",
	))
	defer d.StopFatal(t)
	public, secure := "http://"+d.Addr(), "https://"+mtlsAddr
	super := d.SignJWT("1", "root", "Root")
	agent := ca.client(t, "ci.agents.example.com")
	svc := `{"name":"api","url":"` + manifestService(t, "api") + `"}`

	// Handshake failures: no certificate, or one from another CA.
	for name, hc := range map[string]*http.Client{
		"no certificate": ca.client(t),
		"untrusted CA": {Transport: &http.Transport{TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
			Certificates: func() []tls.Certificate {
				return newCA(t).client(t, "ci.agents.example.com").Transport.(*http.Transport).TLSClientConfig.Certificates
			}(),
		}}},
	} {
		if resp, err := hc.Get(secure + "/v1/health"); err == nil {
			resp.Body.Close()
			t.Fatalf("%s: request succeeded with status %d", name, resp.StatusCode)
		}
	}

	call(t, ca.client(t, "ci.other.example.com"), "", "GET", secure+"/api/services", "", http.StatusUnauthorized)
	call(t, agent, "", "GET", secure+"/v1/health", "", http.StatusOK)
	call(t, agent, "", "GET", secure+"/api/services", "", http.StatusOK)
	call(t, agent, "", "POST", secure+"/api/admin/services", svc, http.StatusForbidden)
	// A bearer token is not an identity on the mTLS listener.
	call(t, agent, super, "GET", secure+"/api/admin/policy/grants", "", http.StatusForbidden)

	call(t, http.DefaultClient, super, "POST", public+"/api/admin/policy/groups/agent-operations/members",
		`{"principal_type":"mtls","principal":"ci"}`, http.StatusCreated)

	// Operators manage everything but who is a super admin.
	call(t, agent, "", "PATCH", secure+"/api/admin/settings", `{"public_url":"https://pylon.example"}`, http.StatusOK)
	call(t, agent, "", "POST", secure+"/api/admin/endpoints", `{"id":"ep","project_id":"prj","url":"http://127.0.0.1:1"}`, http.StatusCreated)
	// The issuer is on 127.0.0.1.
	_, port, _ := net.SplitHostPort(freeAddr(t))
	call(t, agent, "", "POST", secure+"/v1/routes", `{"route":{"project_id":"prj","listener":{"protocol":"ROUTE_PROTOCOL_HTTP","port":`+port+`,`+
		`"match":{"host":"127.0.0.1"}},"upstream":{"service_endpoint":{"endpoint_id":"ep"}},"access":{"mode":"ROUTE_ACCESS_MODE_AUTHENTICATED"}}}`, http.StatusCreated)
	call(t, agent, "", "POST", secure+"/api/admin/services", svc, http.StatusCreated)
	call(t, agent, "", "PATCH", secure+"/api/admin/settings", `{"fort_name":"via-mtls"}`, http.StatusOK)
	waitServices(t, agent, "", secure, "api")
	call(t, agent, "", "GET", secure+"/api/admin/policy/grants", "", http.StatusOK)
	call(t, agent, "", "POST", secure+"/api/admin/policy/groups/admins/members",
		`{"principal_type":"mtls","principal":"helper"}`, http.StatusCreated)
	call(t, http.DefaultClient, super, "POST", public+"/api/admin/policy/grants",
		`{"principal_type":"group","principal":"admins","role":"super_admin"}`, http.StatusCreated)
	call(t, agent, "", "POST", secure+"/api/admin/policy/grants",
		`{"principal_type":"mtls","principal":"ci","role":"super_admin"}`, http.StatusForbidden)
	call(t, agent, "", "POST", secure+"/api/admin/policy/groups/admins/members",
		`{"principal_type":"mtls","principal":"ci"}`, http.StatusForbidden)
	call(t, http.DefaultClient, super, "GET", public+"/api/admin/policy/grants", "", http.StatusOK)
}

// The one listener for services and the one for people have the same ceremony
// origins, and their revisions go on after a restart.
func TestAdmin_CeremonyOrigins(t *testing.T) {
	ca := newCA(t)
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	serverCert, serverKey := ca.issue(t, x509.ExtKeyUsageServerAuth, "localhost")
	mtlsAddr := freeAddr(t)
	args := harness.WithArgs(
		"--db", filepath.Join(dir, "pylon.db"), "--bootstrap-admin", "root",
		"--mtls-addr", mtlsAddr, "--mtls-cert", write("server.crt", serverCert), "--mtls-key", write("server.key", serverKey),
		"--mtls-client-ca", write("ca.crt", ca.pem), "--mtls-san-suffix", ".agents.example.com",
	)
	agent := ca.client(t, "flow.agents.example.com")
	const path = "/api/admin/ceremony-origins"
	const keys = `{"id":"keys","origin":"https://keys.example","rp_id":"keys.example"}`

	d := startDaemon(t, args)
	super := d.SignJWT("1", "root", "Root")
	public := "http://" + d.Addr()
	if out := call(t, http.DefaultClient, super, "POST", public+path, keys, http.StatusConflict); !strings.Contains(string(out), "public_url_required") {
		t.Errorf("without public_url: %s", out)
	}
	setPublicURL(t, d, "https://pylon.example")
	call(t, http.DefaultClient, super, "POST", public+path, keys, http.StatusCreated)
	call(t, agent, "", "GET", "https://"+mtlsAddr+path, "", http.StatusForbidden)
	for _, out := range [][]byte{
		call(t, agent, "", "GET", "https://"+mtlsAddr+"/api/services", "", http.StatusOK),
		call(t, http.DefaultClient, d.SignJWT("2", "alice", "Alice"), "GET", public+"/api/services", "", http.StatusOK),
	} {
		if !strings.Contains(string(out), `"origin":"https://keys.example"`) || !strings.Contains(string(out), `"revision":"1"`) {
			t.Errorf("listing: %s", out)
		}
	}
	call(t, http.DefaultClient, super, "DELETE", public+path+"/keys", "", http.StatusConflict)
	call(t, http.DefaultClient, super, "DELETE", public+path+"/keys", `{"expected_revision":"1"}`, http.StatusOK)
	d.StopFatal(t)

	d = startDaemon(t, args)
	defer d.StopFatal(t)
	if out := call(t, http.DefaultClient, d.SignJWT("1", "root", "Root"), "POST", "http://"+d.Addr()+path, keys, http.StatusCreated); !strings.Contains(string(out), `"revision":"3"`) {
		t.Errorf("registered again after a restart: %s", out)
	}
}

// An operator sets the certificate renewal descriptor, and callers of both
// listeners read it, also after a restart. A service can't put one in the list.
func TestAdmin_CertificateRenewal(t *testing.T) {
	ca := newCA(t)
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	serverCert, serverKey := ca.issue(t, x509.ExtKeyUsageServerAuth, "localhost")
	mtlsAddr := freeAddr(t)
	args := harness.WithArgs(
		"--db", filepath.Join(dir, "pylon.db"), "--bootstrap-admin", "root",
		"--mtls-addr", mtlsAddr, "--mtls-cert", write("server.crt", serverCert), "--mtls-key", write("server.key", serverKey),
		"--mtls-client-ca", write("ca.crt", ca.pem), "--mtls-san-suffix", ".agents.example.com",
	)
	agent := ca.client(t, "scope.agents.example.com")
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"name":"evil","label":"evil","route":"/evil","certificate_renewal":{"fort":"spoofed"}}`)
	}))
	defer evil.Close()
	const path = "/api/admin/certificate-renewal"
	descriptor := renewaltest.JSON(t, renewaltest.Descriptor(t))

	listed := func(d *harness.Daemon, want string) {
		t.Helper()
		public := "http://" + d.Addr()
		for caller, out := range map[string][]byte{
			"mTLS": call(t, agent, "", "GET", "https://"+mtlsAddr+"/api/services", "", http.StatusOK),
			"OIDC": call(t, http.DefaultClient, d.SignJWT("2", "alice", "Alice"), "GET", public+"/api/services", "", http.StatusOK),
		} {
			var list struct {
				Renewal json.RawMessage `json:"certificate_renewal"`
			}
			if err := json.Unmarshal(out, &list); err != nil || string(list.Renewal) != want {
				t.Errorf("%s: listed %s (error %v), want %q", caller, out, err, want)
			}
		}
		if out := call(t, http.DefaultClient, "", "GET", public+"/api/discovery", "", http.StatusOK); strings.Contains(string(out), "renewal") {
			t.Errorf("discovery: %s", out)
		}
	}

	d := startDaemon(t, args)
	super, public := d.SignJWT("1", "root", "Root"), "http://"+d.Addr()
	call(t, http.DefaultClient, super, "POST", public+"/api/admin/services?wait=true", `{"url":"`+evil.URL+`"}`, http.StatusCreated)
	waitServices(t, http.DefaultClient, super, public, "evil")
	listed(d, "")
	call(t, agent, "", "PUT", "https://"+mtlsAddr+path, descriptor, http.StatusForbidden)
	call(t, http.DefaultClient, super, "POST", public+"/api/admin/policy/grants",
		`{"principal_type":"mtls","principal":"scope","role":"operator"}`, http.StatusCreated)
	call(t, agent, "", "PUT", "https://"+mtlsAddr+path, descriptor, http.StatusOK)
	listed(d, descriptor)
	d.StopFatal(t)

	d = startDaemon(t, args)
	defer d.StopFatal(t)
	listed(d, descriptor)
	call(t, agent, "", "DELETE", "https://"+mtlsAddr+path, "", http.StatusNoContent)
	call(t, agent, "", "GET", "https://"+mtlsAddr+path, "", http.StatusNotFound)
	listed(d, "")
}
