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
	l, err := New(Config{Issuer: issuer.cert, File: file, MaxAge: 30 * time.Minute, Now: func() time.Time { return now }})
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
	if _, err := parse(issuer.crl(t, 1, time.Now(), nil), issuer.cert); err == nil {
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
	l, err := New(Config{Issuer: issuer.cert, URL: srv.URL + "/crl", File: file, CACertFile: caFile})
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
	issuer := newCA(t, "a", signs).cert
	for name, cfg := range map[string]Config{
		"no issuer":         {File: "a.crl"},
		"no source":         {Issuer: issuer},
		"plain HTTP":        {Issuer: issuer, URL: "http://ca.example/crl"},
		"credentials":       {Issuer: issuer, URL: "https://user@ca.example/crl"},
		"negative refresh":  {Issuer: issuer, File: "a.crl", Refresh: -1},
		"negative max age":  {Issuer: issuer, File: "a.crl", MaxAge: -1},
		"missing CA bundle": {Issuer: issuer, URL: "https://ca.example/crl", CACertFile: filepath.Join(t.TempDir(), "missing")},
	} {
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "user@") {
			t.Errorf("%s: the error shows the URL: %v", name, err)
		}
	}
}
