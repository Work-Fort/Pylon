// SPDX-License-Identifier: Apache-2.0
package crl

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Pylon/internal/domain"
)

type ca struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newCA(t *testing.T, name string, usage x509.KeyUsage) ca {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: usage,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return ca{cert, key}
}

// crl signs a list, also as a CA that may not.
func (c ca) crl(t *testing.T, number int64, issued time.Time, edit func(*x509.RevocationList), serials ...int64) []byte {
	t.Helper()
	list := &x509.RevocationList{Number: big.NewInt(number), ThisUpdate: issued, NextUpdate: issued.Add(time.Hour)}
	for _, s := range serials {
		list.RevokedCertificateEntries = append(list.RevokedCertificateEntries, x509.RevocationListEntry{SerialNumber: big.NewInt(s), RevocationTime: issued})
	}
	if edit != nil {
		edit(list)
	}
	issuer := *c.cert
	issuer.KeyUsage |= x509.KeyUsageCRLSign
	der, err := x509.CreateRevocationList(rand.Reader, list, &issuer, c.key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// only is a Config.Issuers of one that never changes.
func only(c *x509.Certificate) func() []*x509.Certificate {
	return func() []*x509.Certificate { return []*x509.Certificate{c} }
}

const signs = x509.KeyUsageCertSign | x509.KeyUsageCRLSign

func write(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestList(t *testing.T) {
	issuer, ctx, now := newCA(t, "a", signs), context.Background(), time.Now().Truncate(time.Second)
	start, file := now, filepath.Join(t.TempDir(), "a.crl")
	l, err := New(Config{Issuers: only(issuer.cert), File: file, MaxAge: 30 * time.Minute, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	expect := func(when string, serial int64, want error) {
		t.Helper()
		if got := l.CheckSerial(big.NewInt(serial)); !errors.Is(got, want) || (want == nil && got != nil) {
			t.Errorf("%s: serial %d: %v, want %v", when, serial, got, want)
		}
	}

	expect("before the first sync", 7, domain.ErrRevocationUnknown)
	if l.Sync(ctx) == nil {
		t.Error("accepted a missing file")
	}
	write(t, file, issuer.crl(t, 5, start, nil, 7))
	if err := l.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	expect("listed", 7, domain.ErrCertRevoked)
	expect("not listed", 8, nil)

	// A list that doesn't verify never replaces a good one.
	entry := func(id asn1.ObjectIdentifier, value []byte) func(*x509.RevocationList) {
		return func(l *x509.RevocationList) {
			l.ExtraExtensions = []pkix.Extension{{Id: id, Critical: true, Value: value}}
		}
	}
	tampered := issuer.crl(t, 6, start, nil)
	tampered[len(tampered)-1] ^= 1
	for name, data := range map[string][]byte{
		"empty":                  {},
		"garbage":                []byte("not a list"),
		"another PEM type":       pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuer.cert.Raw}),
		"bad signature":          tampered,
		"other CA":               newCA(t, "b", signs).crl(t, 6, start, nil),
		"other CA, same name":    newCA(t, "a", signs).crl(t, 6, start, nil),
		"lower number":           issuer.crl(t, 4, start, nil),
		"issued earlier":         issuer.crl(t, 6, start.Add(-time.Minute), nil),
		"issued in the future":   issuer.crl(t, 6, start.Add(2*maxClockSkew), nil),
		"expired":                issuer.crl(t, 6, start, func(l *x509.RevocationList) { l.ThisUpdate, l.NextUpdate = start.Add(-2*time.Hour), start }),
		"delta":                  issuer.crl(t, 6, start, entry(oidDeltaCRL, []byte{2, 1, 5})),
		"unknown critical":       issuer.crl(t, 6, start, entry(asn1.ObjectIdentifier{1, 2, 3}, []byte{5, 0})),
		"only CA certificates":   issuer.crl(t, 6, start, entry(oidDistributionPoint, []byte{0x30, 3, 0x82, 1, 0xff})),
		"only some reasons":      issuer.crl(t, 6, start, entry(oidDistributionPoint, []byte{0x30, 4, 0x83, 2, 6, 0x40})),
		"indirect":               issuer.crl(t, 6, start, entry(oidDistributionPoint, []byte{0x30, 3, 0x84, 1, 0xff})),
		"malformed distribution": issuer.crl(t, 6, start, entry(oidDistributionPoint, []byte{0x30, 9})),
		"critical entry": issuer.crl(t, 6, start, func(l *x509.RevocationList) {
			l.RevokedCertificateEntries = []x509.RevocationListEntry{{SerialNumber: big.NewInt(9), RevocationTime: start,
				ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 29}, Critical: true, Value: []byte{0x30, 0}}}}}
		}),
	} {
		write(t, file, data)
		if l.Sync(ctx) == nil {
			t.Errorf("%s: accepted", name)
		}
		expect(name, 7, domain.ErrCertRevoked)
		expect(name, 8, nil)
	}

	// The held list ages without a new one. Its revocations stay.
	now = start.Add(30*time.Minute - time.Second)
	expect("before max age", 8, nil)
	now = now.Add(time.Second)
	expect("at max age", 8, domain.ErrRevocationUnknown)
	expect("at max age", 7, domain.ErrCertRevoked)
	l.cfg.MaxAge = 0
	expect("before NextUpdate", 8, nil)
	now = start.Add(time.Hour)
	expect("at NextUpdate", 8, domain.ErrRevocationUnknown)
	now = start.Add(-maxClockSkew - time.Second)
	expect("clock stepped back", 8, domain.ErrRevocationUnknown)

	// A new list counts, in PEM and with the scope that CAs commonly write.
	now = start.Add(time.Hour)
	name, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte("https://ca.example/crl")})
	if err != nil {
		t.Fatal(err)
	}
	wrap := func(tag byte, b []byte) []byte { return append([]byte{tag, byte(len(b))}, b...) }
	scope := wrap(0x30, append(wrap(0xa0, wrap(0xa0, name)), 0x81, 1, 0xff))
	write(t, file, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: issuer.crl(t, 6, now, entry(oidDistributionPoint, scope), 7, 8)}))
	if err := l.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	expect("new list", 8, domain.ErrCertRevoked)
	expect("new list", 9, nil)
}

// A CA whose key usage doesn't allow lists can't revoke, nor clear.
func TestIssuerMustBeAllowedToSignLists(t *testing.T) {
	issuer := newCA(t, "a", x509.KeyUsageCertSign)
	if _, err := parse(issuer.crl(t, 1, time.Now(), nil), []*x509.Certificate{issuer.cert}); err == nil {
		t.Error("accepted")
	}
}

func TestDownload(t *testing.T) {
	issuer, ctx, now := newCA(t, "a", signs), context.Background(), time.Now().Truncate(time.Second)
	answer := func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "down", http.StatusBadGateway) }
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { answer(w, r) }))
	defer srv.Close()
	dir := t.TempDir()
	caFile, file := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "a.crl")
	write(t, caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	l, err := New(Config{Issuers: only(issuer.cert), URL: srv.URL + "/crl", File: file, CACertFile: caFile})
	if err != nil {
		t.Fatal(err)
	}

	// One source is enough, and the newest list counts.
	write(t, file, issuer.crl(t, 1, now.Add(-time.Minute), nil))
	if l.Sync(ctx) == nil {
		t.Error("a failed download isn't reported")
	}
	if err := l.CheckSerial(big.NewInt(7)); err != nil {
		t.Errorf("list of the file: %v", err)
	}
	answer = func(w http.ResponseWriter, _ *http.Request) { w.Write(issuer.crl(t, 2, now, nil, 7)) } //nolint:errcheck // test
	for range 2 {
		if err := l.Sync(ctx); err != nil {
			t.Errorf("with an older file: %v", err)
		}
		if err := l.CheckSerial(big.NewInt(7)); !errors.Is(err, domain.ErrCertRevoked) {
			t.Errorf("list of the URL: %v", err)
		}
	}

	answer = func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/crl" {
			http.Redirect(w, r, "/other", http.StatusFound)
			return
		}
		w.Write(issuer.crl(t, 3, now, nil)) //nolint:errcheck // test
	}
	if l.Sync(ctx) == nil {
		t.Error("followed a redirect")
	}
}

func TestNewRefuses(t *testing.T) {
	issuer := only(newCA(t, "a", signs).cert)
	for name, cfg := range map[string]Config{
		"no issuer":         {File: "a.crl"},
		"no source":         {Issuers: issuer},
		"plain HTTP":        {Issuers: issuer, URL: "http://ca.example/crl"},
		"credentials":       {Issuers: issuer, URL: "https://user@ca.example/crl"},
		"negative refresh":  {Issuers: issuer, File: "a.crl", Refresh: -1},
		"negative max age":  {Issuers: issuer, File: "a.crl", MaxAge: -1},
		"missing CA bundle": {Issuers: issuer, URL: "https://ca.example/crl", CACertFile: filepath.Join(t.TempDir(), "missing")},
	} {
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "user@") {
			t.Errorf("%s: the error shows the URL: %v", name, err)
		}
	}
}

// A CA that moves to a new key may number its lists from 1 again. An older list
// never comes back, of the same key or another one.
func TestIssuerRotation(t *testing.T) {
	for name, newName := range map[string]string{"same name": "a", "new name": "a 2"} {
		t.Run(name, func(t *testing.T) {
			prev, next, sibling := newCA(t, "a", signs), newCA(t, newName, signs), newCA(t, "b", signs)
			now, file := time.Now().Truncate(time.Second), filepath.Join(t.TempDir(), "a.crl")
			issuers := []*x509.Certificate{prev.cert}
			l, err := New(Config{File: file, Issuers: func() []*x509.Certificate { return issuers }, Now: func() time.Time { return now }})
			if err != nil {
				t.Fatal(err)
			}
			at := func(minutes int) time.Time { return now.Add(time.Duration(minutes-30) * time.Minute) }
			sync := func(what string, data []byte, ok bool) {
				t.Helper()
				write(t, file, data)
				if err := l.Sync(t.Context()); (err == nil) != ok {
					t.Errorf("%s: %v, want accepted: %v", what, err, ok)
				}
			}
			expect := func(what string, serial int64, want error) {
				t.Helper()
				if got := l.CheckSerial(big.NewInt(serial)); !errors.Is(got, want) {
					t.Errorf("%s: serial %d: %v, want %v", what, serial, got, want)
				}
			}

			sync("old key", prev.crl(t, 50, at(1), nil, 7), true)
			sync("new key before it is an issuer", next.crl(t, 1, at(2), nil), false)

			issuers = []*x509.Certificate{prev.cert, next.cert}
			expect("overlap, list of the old key", 8, nil)
			sync("sibling", sibling.crl(t, 60, at(3), nil), false)
			sync("new key, issued earlier", next.crl(t, 1, at(0), nil), false)
			sync("new key, number restarts", next.crl(t, 2, at(4), nil, 8), true)
			expect("revoked by the new key", 8, domain.ErrCertRevoked)
			expect("revoked by the old key only", 7, domain.ErrCertRevoked)
			expect("not revoked", 9, nil)

			sync("new key, lower number", next.crl(t, 1, at(5), nil), false)
			sync("new key, issued earlier than its last", next.crl(t, 3, at(3), nil), false)
			sync("old key, replayed", prev.crl(t, 50, at(1), nil), false)
			sync("old key, lower number", prev.crl(t, 49, at(5), nil), false)
			sync("old key, newer", prev.crl(t, 51, at(5), nil, 7), true)
			sync("new key, lower number after a list of the old key", next.crl(t, 1, at(6), nil), false)
			expect("revoked by the new key, list of the old key", 8, domain.ErrCertRevoked)

			// Without its signer the list clears nothing, but still revokes.
			issuers = []*x509.Certificate{next.cert}
			expect("signer removed", 9, domain.ErrRevocationUnknown)
			expect("signer removed", 7, domain.ErrCertRevoked)
			sync("removed key", prev.crl(t, 52, at(7), nil), false)
			sync("remaining key", next.crl(t, 3, at(8), nil, 8), true)
			expect("remaining key", 9, nil)
			expect("remaining key", 8, domain.ErrCertRevoked)
			if len(l.held) != 1 {
				t.Errorf("holds the lists of %d keys", len(l.held))
			}
		})
	}
}

func TestSyncStatus(t *testing.T) {
	issuer, ctx, start := newCA(t, "a", signs), context.Background(), time.Now().Truncate(time.Second)
	issuers := []*x509.Certificate{issuer.cert}
	now, status, served := start, http.StatusBadGateway, []byte(nil)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		w.Write(served) //nolint:errcheck // test
	}))
	defer srv.Close()
	dir := t.TempDir()
	caFile, file := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "a.crl")
	write(t, caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	l, err := New(Config{Name: "agents", Issuers: func() []*x509.Certificate { return issuers }, URL: srv.URL, File: file, CACertFile: caFile, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	want := func(when string, next time.Time, w domain.SyncStatus) {
		t.Helper()
		got := l.SyncStatus()
		if got.SyncStatus != w || got.Issuer != "agents" || !got.NextUpdate.Equal(next) {
			t.Errorf("%s: %+v, want %+v and next update %s", when, got, w, next)
		}
	}
	sync := func(ctx context.Context) {
		l.Sync(ctx) //nolint:errcheck // the status is what counts
	}

	want("before the first sync", time.Time{}, domain.SyncStatus{})
	sync(ctx)
	want("no source works", time.Time{}, domain.SyncStatus{Failure: "file unreadable", Failures: 1})
	write(t, file, []byte("not a list"))
	sync(ctx)
	want("not a list", time.Time{}, domain.SyncStatus{Failure: "invalid revocation list", Failures: 2})
	write(t, file, issuer.crl(t, 1, start, nil))
	sync(ctx)
	want("one of two sources works", start.Add(time.Hour), domain.SyncStatus{LastSync: start, Fresh: true, Failure: "status 502", Failures: 3})

	// The URL has a newer list than the file from here on.
	now = start.Add(time.Minute)
	status, served = http.StatusOK, issuer.crl(t, 2, now, nil)
	sync(ctx)
	next, read := now.Add(time.Hour), now
	want("both work", next, domain.SyncStatus{LastSync: read, Fresh: true, Failures: 3})
	now = now.Add(time.Minute)
	status = http.StatusNotFound
	sync(ctx)
	want("only the lagging source answers", next, domain.SyncStatus{LastSync: read, Fresh: true, Failure: "status 404", Failures: 4})

	now = next
	want("expired", next, domain.SyncStatus{LastSync: read, Failure: "status 404", Failures: 4})
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	sync(stopped)
	want("shutting down", next, domain.SyncStatus{LastSync: read, Failure: "status 404", Failures: 4})
	write(t, file, served)
	sync(ctx)
	want("only an expired list", next, domain.SyncStatus{LastSync: read, Failure: "revocation list expired", Failures: 5})

	// The list isn't stale, but its signer is no issuer any more.
	now = next.Add(-time.Minute)
	issuers = []*x509.Certificate{newCA(t, "a", signs).cert}
	want("signer removed", next, domain.SyncStatus{LastSync: read, Failure: "revocation list expired", Failures: 5})
	issuers = []*x509.Certificate{issuer.cert}

	l.cfg.MaxAge = 30 * time.Minute
	sync(ctx)
	want("over the maximum age", next, domain.SyncStatus{LastSync: read, Failure: "revocation list too old", Failures: 6})
}
