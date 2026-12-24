// SPDX-License-Identifier: Apache-2.0
package certs_test

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	stdlog "log"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/letsencrypt/pebble/v2/ca"
	"github.com/letsencrypt/pebble/v2/db"
	"github.com/letsencrypt/pebble/v2/va"
	"github.com/letsencrypt/pebble/v2/wfe"
	"github.com/miekg/dns"
)

const (
	eabKeyID  = "kid-1"
	blocked   = "blocked.internal.test"
	certHours = 24
)

// eabKey is a throwaway key for the test CA.
var eabKey = base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))

// testCA is a Pebble server. It resolves every name to loopback and connects to
// tlsPort for tls-alpn-01.
type testCA struct {
	directory string
	client    *http.Client
	tlsPort   int
	dns       *testDNS
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func newTestCA(t *testing.T, requireEAB bool) *testCA {
	t.Helper()
	t.Setenv("PEBBLE_VA_NOSLEEP", "1")
	t.Setenv("PEBBLE_WFE_NONCEREJECT", "0")
	t.Setenv("PEBBLE_AUTHZREUSE", "0") // every order has to answer a challenge
	c := &testCA{tlsPort: freePort(t), dns: newTestDNS(t)}
	quiet := stdlog.New(io.Discard, "", 0)
	store := db.NewMemoryStore()
	if err := errors.Join(store.AddExternalAccountKeyByID(eabKeyID, eabKey), store.AddBlockedDomain(blocked)); err != nil {
		t.Fatal(err)
	}
	authority := ca.New(quiet, store, "", "ecdsa", 0, 1, map[string]ca.Profile{"default": {ValidityPeriod: certHours * 3600}})
	validator := va.New(quiet, freePort(t), c.tlsPort, false, c.dns.addr, store)
	front := wfe.New(quiet, store, validator, authority, []string{"ca.test"}, false, requireEAB, 1, 1)
	srv := httptest.NewTLSServer(front.Handler())
	t.Cleanup(srv.Close)
	c.directory, c.client = srv.URL+wfe.DirectoryPath, srv.Client()
	return c
}

func (c *testCA) challengeAddr() string { return "127.0.0.1:" + strconv.Itoa(c.tlsPort) }

// testDNS answers A queries with loopback and serves the TXT records set as a
// certs.DNSProvider.
type testDNS struct {
	addr string

	mu   sync.Mutex
	txt  map[string]string
	sets int
}

func newTestDNS(t *testing.T) *testDNS {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0") // Pebble asks over TCP
	if err != nil {
		t.Fatal(err)
	}
	d := &testDNS{addr: ln.Addr().String(), txt: map[string]string{}}
	srv := &dns.Server{Listener: ln, Handler: dns.HandlerFunc(d.serve)}
	go srv.ActivateAndServe() //nolint:errcheck // ends with the test
	t.Cleanup(func() { ln.Close() })
	return d
}

func (d *testDNS) serve(w dns.ResponseWriter, q *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(q)
	name := q.Question[0].Name
	head := dns.RR_Header{Name: name, Rrtype: q.Question[0].Qtype, Class: dns.ClassINET}
	switch q.Question[0].Qtype {
	case dns.TypeA:
		m.Answer = append(m.Answer, &dns.A{Hdr: head, A: net.IPv4(127, 0, 0, 1)})
	case dns.TypeTXT:
		d.mu.Lock()
		if v, ok := d.txt[strings.TrimSuffix(name, ".")]; ok {
			m.Answer = append(m.Answer, &dns.TXT{Hdr: head, Txt: []string{v}})
		}
		d.mu.Unlock()
	}
	w.WriteMsg(m) //nolint:errcheck // test
}

func (d *testDNS) SetTXT(_ context.Context, name, value string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.txt[name] = value
	d.sets++
	return nil
}

func (d *testDNS) DeleteTXT(_ context.Context, name, _ string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.txt, name)
	return nil
}
