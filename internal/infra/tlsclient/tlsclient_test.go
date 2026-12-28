// SPDX-License-Identifier: Apache-2.0
package tlsclient_test

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Work-Fort/Pylon/internal/infra/tlsclient"
)

func TestNewHTTPClientWithCACert(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caPath, ca, 0o600); err != nil {
		t.Fatal(err)
	}

	for name, tc := range map[string]struct {
		caPath  string
		trusted bool
	}{
		"no CA file": {"", false},
		"CA file":    {caPath, true},
	} {
		t.Run(name, func(t *testing.T) {
			client, err := tlsclient.NewHTTPClientWithCACert(5*time.Second, tc.caPath)
			if err != nil {
				t.Fatal(err)
			}
			defer client.CloseIdleConnections()
			if client.Timeout != 5*time.Second {
				t.Errorf("timeout %v, want 5s", client.Timeout)
			}
			resp, err := client.Get(srv.URL)
			if err == nil {
				resp.Body.Close()
			}
			if trusted := err == nil; trusted != tc.trusted {
				t.Errorf("trusted = %v (%v), want %v", trusted, err, tc.trusted)
			}
		})
	}
}

func TestNewHTTPClientWithCACertBadFile(t *testing.T) {
	dir := t.TempDir()
	if _, err := tlsclient.NewHTTPClientWithCACert(time.Second, filepath.Join(dir, "missing.pem")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing file: got %v, want fs.ErrNotExist", err)
	}
	notPEM := filepath.Join(dir, "bad.pem")
	if err := os.WriteFile(notPEM, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := tlsclient.NewHTTPClientWithCACert(time.Second, notPEM); err == nil {
		t.Error("file without certificates was accepted")
	}
}

// The pool has the file's certificates and nothing else, so no system root.
func TestLoadCACertPool(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	pool, err := tlsclient.LoadCACertPool(write("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})))
	if err != nil {
		t.Fatal(err)
	}
	want := x509.NewCertPool()
	want.AddCert(srv.Certificate())
	if !pool.Equal(want) {
		t.Error("the pool isn't exactly the file's certificates")
	}
	if _, err := tlsclient.LoadCACertPool(filepath.Join(dir, "missing.pem")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing file: got %v, want fs.ErrNotExist", err)
	}
	for name, data := range map[string]string{"empty": "", "no PEM": "not a certificate", "no certificate": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"} {
		if pool, err := tlsclient.LoadCACertPool(write("bad.pem", []byte(data))); err == nil || pool != nil {
			t.Errorf("%s: got %v, %v", name, pool, err)
		}
	}
}
