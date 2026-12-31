// SPDX-License-Identifier: Apache-2.0
package e2e

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Work-Fort/Pylon/tests/e2e/harness"
)

// intermediate returns a CA under ca that may sign revocation lists.
func (ca testCA) intermediate(t *testing.T, name string) testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return testCA{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

// crl returns the CA's revocation list with these serials.
func (ca testCA) crl(t *testing.T, number int64, serials ...*big.Int) []byte {
	t.Helper()
	return ca.crlUntil(t, number, time.Now().Add(time.Hour), serials...)
}

// crlUntil is crl with a NextUpdate.
func (ca testCA) crlUntil(t *testing.T, number int64, next time.Time, serials ...*big.Int) []byte {
	t.Helper()
	list := &x509.RevocationList{Number: big.NewInt(number), ThisUpdate: time.Now().Add(-time.Second), NextUpdate: next}
	for _, s := range serials {
		list.RevokedCertificateEntries = append(list.RevokedCertificateEntries, x509.RevocationListEntry{SerialNumber: s, RevocationTime: time.Now()})
	}
	der, err := x509.CreateRevocationList(rand.Reader, list, ca.cert, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// certClient is a client with one certificate that keeps its connection.
type certClient struct {
	hc     *http.Client
	serial *big.Int
}

func (ca testCA) certClient(t *testing.T, issuer testCA, h2 bool, san string) certClient {
	t.Helper()
	certPEM, keyPEM := issuer.issue(t, x509.ExtKeyUsageClientAuth, san)
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	tr := &http.Transport{ForceAttemptHTTP2: h2, TLSClientConfig: &tls.Config{RootCAs: pool,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &pair, nil }}}
	t.Cleanup(tr.CloseIdleConnections)
	return certClient{&http.Client{Timeout: 5 * time.Second, Transport: tr}, pair.Leaf.SerialNumber}
}

// status returns the status of a GET, or 0 without an answer, and whether an
// open connection was used.
func (c certClient) status(t *testing.T, url string) (code int, reused bool) {
	t.Helper()
	ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) { reused = i.Reused }})
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return 0, false
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body) //nolint:errcheck // for reuse
	return resp.StatusCode, reused
}

// until polls until the status is want. Every request but the first must use
// the open connection.
func (c certClient) until(t *testing.T, what, url string, want int, limit time.Duration) {
	t.Helper()
	for deadline := time.Now().Add(limit); ; time.Sleep(200 * time.Millisecond) {
		code, reused := c.status(t, url)
		if code == want {
			if !reused {
				t.Errorf("%s: %d on a new connection", what, code)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: %d, want %d", what, code, want)
		}
	}
}

// Revoked certificates and disabled agents lose the mTLS listener, also on open
// connections and as super admins. Operators keep it when Hive doesn't answer.
func TestIssuerPolicies(t *testing.T) {
	t.Parallel() // waits for a second Hive sync
	root := newCA(t)
	agents, ops := root.intermediate(t, "agents"), root.intermediate(t, "ops")

	// Hive disables agt_dev when hive is 1, and doesn't list agents when it is 2.
	var hive atomic.Int32
	hiveArgs := hiveAnswering(t, root, func(w http.ResponseWriter, r *http.Request) {
		state := "AGENT_ACCESS_STATE_ACTIVE"
		switch {
		case r.URL.Path == "/v1/directory/teams":
			fmt.Fprint(w, svcTeam) // the harness waits for a healthy Pylon
			return
		case hive.Load() == 2:
			w.WriteHeader(http.StatusBadGateway)
			return
		case r.URL.Path != "/v1/directory/principals":
			http.NotFound(w, r)
			return
		case hive.Load() == 1:
			state = "AGENT_ACCESS_STATE_DISABLED"
		}
		fmt.Fprintf(w, `{"etag":"v%d","principals":[{"kind":"agent","principal":"agt_dev","agent_access_state":"%s"},`+
			`{"kind":"agent","principal":"agt_ops","agent_access_state":"AGENT_ACCESS_STATE_ACTIVE"},{"kind":"agent","principal":"agt_old"}]}`, hive.Load(), state)
	})
	var list atomic.Value
	list.Store(agents.crl(t, 1))
	certPEM, keyPEM := root.issue(t, x509.ExtKeyUsageServerAuth, "localhost")
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	crls := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write(list.Load().([]byte)) })) //nolint:errcheck // test
	crls.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
	crls.StartTLS()
	defer crls.Close()

	rootFile, addr := writeFile(t, "root.crt", root.pem), freeAddr(t)
	policies := writeFile(t, "policies.yaml", fmt.Appendf(nil, `
issuers:
  - name: agents
    ca_file: %s
    san_suffix: .agents.example.com
    class: agent
    crl_url: %s/agents.crl
    crl_ca_file: %s
    crl_refresh_interval: 1s
  - name: operators
    ca_file: %s
    san_suffix: .ops.example.com
    class: operator
    allowed_identities: [recovery]
    crl_file: %s
`, writeFile(t, "agents.crt", agents.pem), crls.URL, rootFile, writeFile(t, "ops.crt", ops.pem), writeFile(t, "ops.crl", ops.crl(t, 1))))
	d := startDaemon(t, harness.WithArgs(append(hiveArgs,
		"--db", filepath.Join(t.TempDir(), "pylon.db"),
		"--bootstrap-admin", "mtls:agt_dev,mtls:agt_ops,mtls:agt_old,mtls:recovery,mtls:stranger",
		"--mtls-addr", addr, "--mtls-cert", writeFile(t, "server.crt", certPEM), "--mtls-key", writeFile(t, "server.key", keyPEM),
		"--mtls-issuer-policy-file", policies)...))
	defer d.StopFatal(t)
	url := "https://" + addr + "/api/admin/policy/grants" // for operators and super admins

	// Until the first syncs, every agent is refused.
	first := root.certClient(t, agents, false, "agt_dev.agents.example.com")
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if code, _ := first.status(t, url); code == http.StatusOK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("agt_dev is never let in")
		}
	}
	overH2 := root.certClient(t, agents, true, "agt_dev.agents.example.com")
	revoked := root.certClient(t, agents, false, "agt_ops.agents.example.com")
	revokedH2 := root.certClient(t, agents, true, "agt_ops.agents.example.com")
	operator := root.certClient(t, ops, false, "recovery.ops.example.com")
	for name, tc := range map[string]struct {
		c    certClient
		want int
	}{
		"agent over HTTP/2":         {overH2, 200},
		"agent to revoke":           {revoked, 200},
		"agent to revoke, HTTP/2":   {revokedH2, 200},
		"operator":                  {operator, 200},
		"agent without a state":     {root.certClient(t, agents, false, "agt_old.agents.example.com"), 403},
		"unknown agent":             {root.certClient(t, agents, false, "stranger.agents.example.com"), 403},
		"unlisted operator":         {root.certClient(t, ops, false, "stranger.ops.example.com"), 403},
		"operator CA, agent SAN":    {root.certClient(t, ops, false, "agt_dev.agents.example.com"), 0},
		"agent CA, operator SAN":    {root.certClient(t, agents, false, "recovery.ops.example.com"), 0},
		"shared root as the issuer": {root.certClient(t, root, false, "agt_dev.agents.example.com"), 0},
	} {
		if code, _ := tc.c.status(t, url); code != tc.want {
			t.Errorf("%s: %d, want %d", name, code, tc.want)
		}
	}

	list.Store(agents.crl(t, 2, revoked.serial, revokedH2.serial))
	revoked.until(t, "revoked", url, http.StatusUnauthorized, 10*time.Second)
	revokedH2.until(t, "revoked, HTTP/2", url, http.StatusUnauthorized, 10*time.Second)
	revoked.hc.CloseIdleConnections()
	if code, _ := revoked.status(t, url); code != 0 {
		t.Errorf("revoked, new connection: %d", code)
	}
	if code, _ := root.certClient(t, agents, false, "agt_ops.agents.example.com").status(t, url); code != http.StatusOK {
		t.Errorf("renewed: %d", code)
	}

	hive.Store(1)
	first.until(t, "disabled", url, http.StatusForbidden, 45*time.Second) // 30 to the next sync
	overH2.until(t, "disabled, HTTP/2", url, http.StatusForbidden, time.Second)
	if code, _ := root.certClient(t, agents, false, "agt_dev.agents.example.com").status(t, url); code != http.StatusForbidden {
		t.Errorf("disabled, another certificate: %d", code)
	}

	// Without an answer since the start, agents stay out and operators don't.
	hive.Store(2)
	d.StopFatal(t)
	addr2 := freeAddr(t)
	d2 := startDaemon(t, harness.WithUnhealthyStart(), harness.WithArgs(append(hiveArgs,
		"--bootstrap-admin", "mtls:agt_ops,mtls:recovery",
		"--mtls-addr", addr2, "--mtls-cert", writeFile(t, "server.crt", certPEM), "--mtls-key", writeFile(t, "server.key", keyPEM),
		"--mtls-issuer-policy-file", policies)...))
	defer d2.StopFatal(t)
	url = "https://" + addr2 + "/api/admin/policy/grants"
	agent := root.certClient(t, agents, false, "agt_ops.agents.example.com")
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		code, _ := agent.status(t, url)
		if code == http.StatusForbidden {
			break // its certificate is fine, so the list was read
		}
		if code != 0 || time.Now().After(deadline) {
			t.Fatalf("agent without Hive: %d", code)
		}
	}
	if code, _ := operator.status(t, url); code != http.StatusOK {
		t.Errorf("operator without Hive: %d", code)
	}
}

// The CA of a policy moves to a new certificate while Pylon runs.
func TestIssuerRotation(t *testing.T) {
	t.Parallel()
	root := newCA(t)
	prev, next, sibling := root.intermediate(t, "services"), root.intermediate(t, "services 2"), root.intermediate(t, "services 3")
	caFile, crlFile := writeFile(t, "ca.crt", prev.pem), writeFile(t, "ca.crl", prev.crl(t, 50))
	replace := func(path string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path+".new", data, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path+".new", path); err != nil {
			t.Fatal(err)
		}
	}
	policies := writeFile(t, "policies.yaml", fmt.Appendf(nil, `
issuers:
  - name: services
    ca_file: %s
    san_suffix: .services.example.com
    class: service
    allowed_identities: [ci]
    crl_file: %s
    crl_refresh_interval: 1s
`, caFile, crlFile))
	certPEM, keyPEM := root.issue(t, x509.ExtKeyUsageServerAuth, "localhost")
	addr := freeAddr(t)
	d := startDaemon(t, harness.WithArgs("--bootstrap-admin", "mtls:ci",
		"--mtls-addr", addr, "--mtls-cert", writeFile(t, "server.crt", certPEM), "--mtls-key", writeFile(t, "server.key", keyPEM),
		"--mtls-issuer-policy-file", policies))
	defer d.StopFatal(t)
	url := "https://" + addr + "/api/admin/policy/grants"
	client := func(issuer testCA) certClient { return root.certClient(t, issuer, false, "ci.services.example.com") }
	expect := func(what string, c certClient, want int, wantReused bool) {
		t.Helper()
		if code, reused := c.status(t, url); code != want || reused != wantReused {
			t.Errorf("%s: %d (reused connection: %v), want %d (%v)", what, code, reused, want, wantReused)
		}
	}

	onOld := client(prev)
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if code, _ := onOld.status(t, url); code == http.StatusOK {
			break // the list was read
		}
		if time.Now().After(deadline) {
			t.Fatal("the old CA is never let in")
		}
	}
	expect("new CA before the file has it", client(next), 0, false)

	replace(caFile, append(bytes.Clone(prev.pem), next.pem...))
	onNew := client(next)
	expect("overlap, new CA", onNew, 200, false)
	expect("overlap, old CA, open connection", onOld, 200, true)
	expect("overlap, old CA, new connection", client(prev), 200, false)
	expect("overlap, sibling CA", client(sibling), 0, false)

	// The new key numbers its lists from 1. Once its revocation counts, its list is in use.
	revoked := client(next)
	expect("to revoke", revoked, 200, false)
	replace(crlFile, next.crl(t, 1, revoked.serial))
	revoked.until(t, "revoked by the new CA", url, http.StatusUnauthorized, 10*time.Second)
	expect("list of the new CA, old CA", onOld, 200, true)
	expect("list of the new CA, new CA", onNew, 200, true)

	if err := os.WriteFile(caFile, next.pem[:len(next.pem)/2], 0o600); err != nil {
		t.Fatal(err)
	}
	expect("half a file, open connection", onOld, 200, true)
	expect("half a file, new connection", client(next), 200, false)

	replace(caFile, next.pem)
	expect("old CA removed, open connection", onOld, 401, true)
	expect("old CA removed, new connection", client(prev), 0, false)
	expect("old CA removed, new CA, open connection", onNew, 200, true)
	expect("old CA removed, new CA, new connection", client(next), 200, false)
}
