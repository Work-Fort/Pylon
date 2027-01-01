// SPDX-License-Identifier: Apache-2.0
package daemon_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Work-Fort/Pylon/internal/daemon"
	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/crl"
	"github.com/Work-Fort/Pylon/internal/infra/sqlite"
	"github.com/Work-Fort/Pylon/internal/startup"
)

const (
	agentSuffix   = ".agents.example.com"
	serviceSuffix = ".services.example.com"
	opsSuffix     = ".ops.example.com"
)

// certAuthority is a CA and the chain that its clients send after their own certificate.
type certAuthority struct {
	cert  *x509.Certificate
	key   *ecdsa.PrivateKey
	chain [][]byte
}

// sign creates a certificate from tmpl. A nil parent signs itself.
func sign(t *testing.T, parent *certAuthority, tmpl *x509.Certificate) certAuthority {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl.NotBefore, tmpl.NotAfter = time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	issuer, signer := tmpl, key
	var chain [][]byte
	if parent != nil {
		issuer, signer, chain = parent.cert, parent.key, parent.chain
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return certAuthority{cert, key, append([][]byte{der}, chain...)}
}

func newAuthority(t *testing.T, parent *certAuthority, name string) certAuthority {
	t.Helper()
	return sign(t, parent, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	})
}

// client returns a client certificate, followed by the issuers up to the root.
func (a certAuthority) client(t *testing.T, serial int64, sans ...string) tls.Certificate {
	t.Helper()
	return a.leaf(t, serial, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, sans...)
}

func (a certAuthority) leaf(t *testing.T, serial int64, usage []x509.ExtKeyUsage, sans ...string) tls.Certificate {
	t.Helper()
	c := sign(t, &a, &x509.Certificate{SerialNumber: big.NewInt(serial), ExtKeyUsage: usage, KeyUsage: x509.KeyUsageDigitalSignature, DNSNames: sans})
	return tls.Certificate{Certificate: c.chain, PrivateKey: c.key}
}

// writeCRL writes the authority's list with these revoked serials to path.
func (a certAuthority) writeCRL(t *testing.T, path string, number int64, signer certAuthority, serials ...int64) {
	t.Helper()
	list := &x509.RevocationList{Number: big.NewInt(number), ThisUpdate: time.Now().Add(-time.Second), NextUpdate: time.Now().Add(time.Hour)}
	for _, s := range serials {
		list.RevokedCertificateEntries = append(list.RevokedCertificateEntries, x509.RevocationListEntry{SerialNumber: big.NewInt(s), RevocationTime: time.Now()})
	}
	der, err := x509.CreateRevocationList(rand.Reader, list, signer.cert, signer.key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, der, 0o600); err != nil {
		t.Fatal(err)
	}
}

// activeAgents is a domain.AgentAccess that a test can change.
type activeAgents struct {
	mu  sync.Mutex
	ids map[string]bool
}

func (a *activeAgents) AgentActive(id string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.ids[id]
}

func (a *activeAgents) set(ids ...string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.ids = map[string]bool{}
	for _, id := range ids {
		a.ids[id] = true
	}
}

// policyListener is an mTLS listener with a policy per class. All issuers are
// under one root, and every client in it is a super admin.
type policyListener struct {
	root, agents, services, ops certAuthority
	active                      *activeAgents
	crlFile, caFile             string // of the issuer agents
	now                         time.Time
	mu                          sync.Mutex
	list                        interface{ Sync(context.Context) error }
	addr                        string
	server                      *x509.CertPool
}

// only is an IssuerPolicy.Issuers that never changes.
func only(certs ...*x509.Certificate) func() []*x509.Certificate {
	return func() []*x509.Certificate { return certs }
}

// pemOf returns the certificates of these CAs as in a CA file.
func pemOf(cas ...certAuthority) []byte {
	var out []byte
	for _, ca := range cas {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw})...)
	}
	return out
}

func writeCA(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func newPolicyListener(t *testing.T) *policyListener {
	t.Helper()
	l := &policyListener{active: &activeAgents{}, crlFile: filepath.Join(t.TempDir(), "agents.crl"), caFile: filepath.Join(t.TempDir(), "agents.crt"), now: time.Now()}
	l.root = newAuthority(t, nil, "root")
	l.agents, l.services, l.ops = newAuthority(t, &l.root, "agents"), newAuthority(t, &l.root, "services"), newAuthority(t, &l.root, "ops")
	l.active.set("agt_dev")

	writeCA(t, l.caFile, pemOf(l.agents))
	agentCAs, err := daemon.NewIssuerReloader("agents", l.caFile, startup.ReadIssuerCAs)
	if err != nil {
		t.Fatal(err)
	}
	list, err := crl.New(crl.Config{Issuers: agentCAs.Issuers, File: l.crlFile, Now: func() time.Time {
		l.mu.Lock()
		defer l.mu.Unlock()
		return l.now
	}})
	if err != nil {
		t.Fatal(err)
	}
	l.list = list
	l.agents.writeCRL(t, l.crlFile, 1, l.agents)
	l.sync(t)

	ctx := t.Context()
	store, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	if _, err := store.Seed(ctx, domain.Seed{Settings: domain.Settings{PollInterval: "1h", ProbeTimeout: "1s"}}); err != nil {
		t.Fatal(err)
	}
	var admins []domain.PrincipalRef
	for _, id := range []string{"agt_dev", "agt_qa", "builds", "recovery", "root", "stranger"} {
		admins = append(admins, domain.ParsePrincipalRef("mtls:"+id))
	}
	registry := daemon.NewRegistry(&fakeProber{}, nil)
	admin := daemon.NewAdmin(store, registry, admins)
	if err := admin.Load(ctx); err != nil {
		t.Fatal(err)
	}

	serverCert := sign(t, &l.root, &x509.Certificate{SerialNumber: big.NewInt(2), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	crt, key := writeKeyPair(t, tls.Certificate{Certificate: serverCert.chain, PrivateKey: serverCert.key})
	l.server = x509.NewCertPool()
	l.server.AddCert(l.root.cert)
	srv, err := daemon.NewMTLSServer(daemon.ServerConfig{Registry: registry, Admin: admin}, daemon.MTLSConfig{
		CertFile: crt, KeyFile: key, Agents: l.active,
		Policies: []daemon.IssuerPolicy{
			{Name: "agents", Issuers: agentCAs.Issuers, SANSuffix: agentSuffix, Class: domain.ClassAgent, Revocation: list},
			{Name: "services", Issuers: only(l.services.cert), SANSuffix: serviceSuffix, Class: domain.ClassService, AllowedIdentities: []string{"builds"}},
			{Name: "ops", Issuers: only(l.ops.cert), SANSuffix: opsSuffix, Class: domain.ClassOperator, AllowedIdentities: []string{"recovery"}},
			{Name: "services of the ops CA", Issuers: only(l.ops.cert), SANSuffix: serviceSuffix, Class: domain.ClassService, AllowedIdentities: []string{"builds"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.ErrorLog = log.New(io.Discard, "", 0)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l.addr = ln.Addr().String()
	go srv.ServeTLS(ln, "", "") //nolint:errcheck // closed below
	t.Cleanup(func() { srv.Close() })
	return l
}

func (l *policyListener) sync(t *testing.T) {
	t.Helper()
	if err := l.list.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func (l *policyListener) advance(d time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.now = l.now.Add(d)
}

// caller is a client that keeps its connection open.
type caller struct {
	l  *policyListener
	hc *http.Client
}

func (l *policyListener) caller(t *testing.T, cert tls.Certificate, h2 bool) caller {
	t.Helper()
	tr := &http.Transport{ForceAttemptHTTP2: h2, TLSClientConfig: &tls.Config{
		RootCAs: l.server,
		// Certificates would hold back one that no accepted issuer signed.
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &cert, nil },
		ClientSessionCache:   tls.NewLRUClientSessionCache(4),
	}}
	t.Cleanup(tr.CloseIdleConnections)
	return caller{l, &http.Client{Transport: tr, Timeout: 10 * time.Second}}
}

// get returns the status for a path, 0 if the handshake failed, and whether an
// open connection was used.
func (c caller) get(t *testing.T, path string) (status int, reused bool) {
	t.Helper()
	ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) { reused = i.Reused }})
	req, err := http.NewRequestWithContext(ctx, "GET", "https://"+c.l.addr+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		// How the client words a refused handshake depends on the protocol.
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			t.Fatal(err)
		}
		return 0, false
	}
	defer resp.Body.Close()
	if want := c.hc.Transport.(*http.Transport).ForceAttemptHTTP2; want != (resp.ProtoMajor == 2) {
		t.Errorf("answer over %s", resp.Proto)
	}
	io.Copy(io.Discard, resp.Body) //nolint:errcheck // for reuse
	return resp.StatusCode, reused
}

// adminPath needs the super admin role.
const adminPath = "/api/admin/policy/grants"

func (c caller) expect(t *testing.T, what string, status int, reused bool) {
	t.Helper()
	for _, path := range []string{adminPath, "/v1/health"} {
		if got, r := c.get(t, path); got != status || (status != 0 && r != reused) {
			t.Errorf("%s: %s = %d (reused connection: %v), want %d (%v)", what, path, got, r, status, reused)
		}
		reused = true
	}
}

func TestIssuerPolicies(t *testing.T) {
	l := newPolicyListener(t)
	l.active.set("agt_dev", "builds", "recovery", "root")
	below := newAuthority(t, &l.agents, "below agents")
	stranger := newAuthority(t, nil, "agents") // same name, other key
	server := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}

	for name, tc := range map[string]struct {
		cert tls.Certificate
		want int
	}{
		"agent":                 {l.agents.client(t, 10, "agt_dev"+agentSuffix), 200},
		"agent, other SAN":      {l.agents.client(t, 10, "AGT_dev"+agentSuffix, "host.example.com"), 200},
		"service":               {l.services.client(t, 10, "builds"+serviceSuffix), 200},
		"operator":              {l.ops.client(t, 10, "recovery"+opsSuffix), 200},
		"service of the ops CA": {l.ops.client(t, 10, "builds"+serviceSuffix), 200},

		// The certificate is wrong.
		"service CA, agent SAN":    {l.services.client(t, 10, "agt_dev"+agentSuffix), 0},
		"agent CA, service SAN":    {l.agents.client(t, 10, "builds"+serviceSuffix), 0},
		"agent CA, operator SAN":   {l.agents.client(t, 10, "recovery"+opsSuffix), 0},
		"root CA":                  {l.root.client(t, 10, "agt_dev"+agentSuffix), 0},
		"CA below the agent CA":    {below.client(t, 10, "agt_dev"+agentSuffix), 0},
		"unrelated CA":             {stranger.client(t, 10, "agt_dev"+agentSuffix), 0},
		"server certificate":       {l.agents.leaf(t, 10, server, "agt_dev"+agentSuffix), 0},
		"no extended key usage":    {l.agents.leaf(t, 10, nil, "agt_dev"+agentSuffix), 0},
		"any extended key usage":   {l.agents.leaf(t, 10, []x509.ExtKeyUsage{x509.ExtKeyUsageAny}, "agt_dev"+agentSuffix), 0},
		"no SAN":                   {l.agents.client(t, 10), 0},
		"two IDs":                  {l.agents.client(t, 10, "agt_dev"+agentSuffix, "root"+agentSuffix), 0},
		"wildcard":                 {l.agents.client(t, 10, "*"+agentSuffix), 0},
		"ID and wildcard":          {l.agents.client(t, 10, "agt_dev"+agentSuffix, "*"+agentSuffix), 0},
		"nested label":             {l.agents.client(t, 10, "a.agt_dev"+agentSuffix), 0},
		"matches two ops policies": {l.ops.client(t, 10, "recovery"+opsSuffix, "builds"+serviceSuffix), 0},

		// The certificate is fine, but the caller has no access. All are super
		// admins, and some are active agents.
		"unknown agent":         {l.agents.client(t, 10, "stranger"+agentSuffix), 403},
		"unlisted service":      {l.services.client(t, 10, "root"+serviceSuffix), 403},
		"unlisted operator":     {l.ops.client(t, 10, "root"+opsSuffix), 403},
		"service listed as ops": {l.services.client(t, 10, "recovery"+serviceSuffix), 403},
	} {
		l.caller(t, tc.cert, false).expect(t, name, tc.want, false)
	}
}

// both runs f for HTTP/1.1 and HTTP/2.
func both(t *testing.T, f func(t *testing.T, h2 bool)) {
	t.Run("HTTP/1.1", func(t *testing.T) { f(t, false) })
	t.Run("HTTP/2", func(t *testing.T) { f(t, true) })
}

func TestRevokedCertificate(t *testing.T) {
	both(t, func(t *testing.T, h2 bool) {
		l := newPolicyListener(t)
		old := l.agents.client(t, 10, "agt_dev"+agentSuffix)
		open := l.caller(t, old, h2)
		open.expect(t, "before", 200, false)
		renewed := l.caller(t, l.agents.client(t, 11, "agt_dev"+agentSuffix), h2)
		// The same serial of another issuer is another certificate.
		service := l.caller(t, l.services.client(t, 10, "builds"+serviceSuffix), h2)

		l.agents.writeCRL(t, l.crlFile, 2, l.agents, 10)
		l.sync(t)
		open.expect(t, "revoked, open connection", 401, true)
		open.hc.CloseIdleConnections()
		open.expect(t, "revoked, resumed session", 0, false)
		l.caller(t, old, h2).expect(t, "revoked, new connection", 0, false)
		renewed.expect(t, "renewed", 200, false)
		service.expect(t, "same serial, other issuer", 200, false)

		// A list of another CA doesn't count, and the old one runs out.
		l.agents.writeCRL(t, l.crlFile, 3, l.services)
		if l.list.Sync(t.Context()) == nil {
			t.Error("accepted a list with a bad signature")
		}
		open.expect(t, "bad list", 0, false)
		renewed.expect(t, "bad list", 200, true)
		l.advance(2 * time.Hour)
		renewed.expect(t, "stale list, open connection", 401, true)
		l.caller(t, l.agents.client(t, 12, "agt_dev"+agentSuffix), h2).expect(t, "stale list, new connection", 0, false)
		service.expect(t, "stale list of another issuer", 200, true)
	})
}

// Hive's answer counts for all certificates of the agent, whatever its role.
func TestQuarantinedAgent(t *testing.T) {
	both(t, func(t *testing.T, h2 bool) {
		l := newPolicyListener(t)
		first := l.caller(t, l.agents.client(t, 10, "agt_dev"+agentSuffix), h2)
		first.expect(t, "active", 200, false)
		ops := l.caller(t, l.ops.client(t, 10, "recovery"+opsSuffix), h2)
		ops.expect(t, "operator", 200, false)

		l.active.set() // also what a stale copy says
		first.expect(t, "disabled, open connection", 403, true)
		first.hc.CloseIdleConnections()
		first.expect(t, "disabled, new connection", 403, false)
		l.caller(t, l.agents.client(t, 11, "agt_dev"+agentSuffix), h2).expect(t, "disabled, second certificate", 403, false)
		ops.expect(t, "operator without Hive", 200, true)
		l.caller(t, l.services.client(t, 10, "builds"+serviceSuffix), h2).expect(t, "service without Hive", 200, false)

		l.active.set("agt_dev")
		first.expect(t, "active again", 200, true)
	})
}

func TestIssuerPoliciesRefused(t *testing.T) {
	ca, other, third := newAuthority(t, nil, "ca"), newAuthority(t, nil, "other"), newAuthority(t, nil, "third")
	leaf := sign(t, &ca, &x509.Certificate{SerialNumber: big.NewInt(2)})
	crt, key := writeKeyPair(t, tls.Certificate{Certificate: leaf.chain, PrivateKey: leaf.key})
	agents := daemon.IssuerPolicy{Name: "a", Issuers: only(ca.cert), SANSuffix: agentSuffix, Class: domain.ClassAgent}
	service := daemon.IssuerPolicy{Name: "s", Issuers: only(ca.cert), SANSuffix: serviceSuffix, Class: domain.ClassService, AllowedIdentities: []string{"ci"}}
	edit := func(p daemon.IssuerPolicy, f func(*daemon.IssuerPolicy)) []daemon.IssuerPolicy {
		f(&p)
		return []daemon.IssuerPolicy{p}
	}
	base := daemon.MTLSConfig{CertFile: crt, KeyFile: key, Agents: &activeAgents{}}
	with := func(f func(*daemon.MTLSConfig)) daemon.MTLSConfig {
		c := base
		c.Policies = []daemon.IssuerPolicy{agents, service}
		f(&c)
		return c
	}
	if _, err := daemon.NewMTLSServer(daemon.ServerConfig{}, with(func(*daemon.MTLSConfig) {})); err != nil {
		t.Fatal(err)
	}
	// The certificates of one policy may share their name and key.
	if _, err := daemon.NewMTLSServer(daemon.ServerConfig{}, with(func(c *daemon.MTLSConfig) {
		c.Policies[0].Issuers = only(ca.cert, ca.cert, other.cert)
	})); err != nil {
		t.Error(err)
	}
	for want, cfg := range map[string]daemon.MTLSConfig{
		"replace the client CA":     with(func(c *daemon.MTLSConfig) { c.ClientCAFile = crt }),
		"SAN suffix: remove":        with(func(c *daemon.MTLSConfig) { c.SANSuffix = agentSuffix }),
		"certificate and key":       with(func(c *daemon.MTLSConfig) { c.KeyFile = "" }),
		"needs the agent directory": with(func(c *daemon.MTLSConfig) { c.Agents = nil }),
		"must be a CA": with(func(c *daemon.MTLSConfig) {
			c.Policies = edit(agents, func(p *daemon.IssuerPolicy) { p.Issuers = only(ca.cert, leaf.cert) })
		}),
		"SAN suffix is required": with(func(c *daemon.MTLSConfig) {
			c.Policies = edit(agents, func(p *daemon.IssuerPolicy) { p.SANSuffix = "." })
		}),
		"unknown class": with(func(c *daemon.MTLSConfig) { c.Policies = edit(agents, func(p *daemon.IssuerPolicy) { p.Class = "" }) }),
		"needs allowed identities": with(func(c *daemon.MTLSConfig) {
			c.Policies = edit(service, func(p *daemon.IssuerPolicy) { p.AllowedIdentities = nil })
		}),
		"takes no allowed": with(func(c *daemon.MTLSConfig) {
			c.Policies = edit(agents, func(p *daemon.IssuerPolicy) { p.AllowedIdentities = []string{"ci"} })
		}),
		`"a" and "s" have the same issuer`: with(func(c *daemon.MTLSConfig) {
			c.Policies = []daemon.IssuerPolicy{agents, service}
			c.Policies[0].Issuers = only(ca.cert, other.cert)
			c.Policies[1].Issuers, c.Policies[1].SANSuffix = only(third.cert, other.cert), agentSuffix
		}),
		"same issuer and SAN suffix": with(func(c *daemon.MTLSConfig) {
			c.Policies = append(c.Policies, edit(service, func(p *daemon.IssuerPolicy) { p.SANSuffix = "Agents.example.com" })...)
		}),
	} {
		if _, err := daemon.NewMTLSServer(daemon.ServerConfig{}, cfg); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error = %v, want %q", err, want)
		}
	}
}

// The CA of the agents moves to a new certificate while Pylon runs.
func TestIssuerRotation(t *testing.T) {
	both(t, func(t *testing.T, h2 bool) {
		l := newPolicyListener(t)
		next, sibling := newAuthority(t, &l.root, "agents"), newAuthority(t, &l.root, "agents")
		oldCert, newCert := l.agents.client(t, 10, "agt_dev"+agentSuffix), next.client(t, 11, "agt_dev"+agentSuffix)
		siblingCert := sibling.client(t, 12, "agt_dev"+agentSuffix)
		onOld, onNew := l.caller(t, oldCert, h2), l.caller(t, newCert, h2)
		onOld.expect(t, "old CA", 200, false)
		onNew.expect(t, "new CA before the file has it", 0, false)

		writeCA(t, l.caFile, pemOf(l.agents, next))
		onNew.expect(t, "overlap, new CA", 200, false)
		onOld.expect(t, "overlap, old CA, open connection", 200, true)
		l.caller(t, oldCert, h2).expect(t, "overlap, old CA, new connection", 200, false)
		l.caller(t, siblingCert, h2).expect(t, "overlap, sibling CA", 0, false)
		l.caller(t, l.services.client(t, 10, "agt_dev"+agentSuffix), h2).expect(t, "overlap, CA of another policy", 0, false)
		l.caller(t, l.root.client(t, 10, "agt_dev"+agentSuffix), h2).expect(t, "overlap, root", 0, false)

		// The new key starts its numbers again, and its list covers both.
		next.writeCRL(t, l.crlFile, 1, next, 13)
		l.sync(t)
		onOld.expect(t, "list of the new CA, old CA", 200, true)
		onNew.expect(t, "list of the new CA, new CA", 200, true)
		l.caller(t, next.client(t, 13, "agt_dev"+agentSuffix), h2).expect(t, "revoked by the new CA", 0, false)

		for name, data := range map[string][]byte{
			"empty":     {},
			"cut off":   pemOf(l.agents, next)[:len(pemOf(l.agents))+100],
			"not a CA":  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: oldCert.Certificate[0]}),
			"not a PEM": []byte("garbage"),
		} {
			writeCA(t, l.caFile, data)
			onOld.expect(t, name+" file, open connection", 200, true)
			l.caller(t, newCert, h2).expect(t, name+" file, new connection", 200, false)
			l.caller(t, siblingCert, h2).expect(t, name+" file, sibling CA", 0, false)
		}
		if err := os.Remove(l.caFile); err != nil {
			t.Fatal(err)
		}
		onOld.expect(t, "no file", 200, true)

		writeCA(t, l.caFile, pemOf(next))
		onOld.expect(t, "old CA removed, open connection", 401, true)
		onOld.hc.CloseIdleConnections()
		onOld.expect(t, "old CA removed, resumed session", 0, false)
		l.caller(t, oldCert, h2).expect(t, "old CA removed, new connection", 0, false)
		onNew.expect(t, "old CA removed, new CA", 200, true)
		l.caller(t, newCert, h2).expect(t, "old CA removed, new CA, new connection", 200, false)

	})
}

func TestIssuerReloader(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ca.crt")
	if _, err := daemon.NewIssuerReloader("a", path, startup.ReadIssuerCAs); err == nil {
		t.Error("started without the file")
	}
	writeCA(t, path, []byte("garbage"))
	if _, err := daemon.NewIssuerReloader("a", path, startup.ReadIssuerCAs); err == nil {
		t.Error("started with an invalid file")
	}

	first, second := newAuthority(t, nil, "ca"), newAuthority(t, nil, "ca")
	writeCA(t, path, pemOf(first))
	reads := 0
	r, err := daemon.NewIssuerReloader("a", path, func(p string) ([]*x509.Certificate, error) {
		reads++ // under the lock of the reloader
		return startup.ReadIssuerCAs(p)
	})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if got := r.Issuers(); len(got) != 1 || !got[0].Equal(first.cert) {
				t.Errorf("%d certificates", len(got))
			}
		})
	}
	wg.Wait()
	if reads != 1 {
		t.Errorf("read an unchanged file %d times", reads)
	}

	// A renamed file counts, even with the size and time of the one before.
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	writeCA(t, path+".new", pemOf(second))
	if err := errors.Join(os.Chtimes(path+".new", info.ModTime(), info.ModTime()), os.Rename(path+".new", path)); err != nil {
		t.Fatal(err)
	}
	if got := r.Issuers(); len(got) != 1 || !got[0].Equal(second.cert) {
		t.Error("kept the certificate of a replaced file")
	}
}
