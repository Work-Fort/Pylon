// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/charmbracelet/log"
)

// routeCert is the certificate of one tls terminate route. It asks the
// source at every handshake, so a renewed certificate needs no reload.
type routeCert struct {
	host   string
	source func(host string) (*tls.Certificate, error)
	last   atomic.Pointer[tls.Certificate]
}

// newRouteCert fails while the source has no certificate for host.
func newRouteCert(host string, source func(string) (*tls.Certificate, error)) (*routeCert, error) {
	if source == nil {
		return nil, errors.New("no certificate source")
	}
	cert, err := source(host)
	if err != nil {
		return nil, err
	}
	if cert == nil {
		return nil, fmt.Errorf("no certificate for %s", host)
	}
	c := &routeCert{host: host, source: source}
	c.last.Store(cert)
	return c, nil
}

// get is a tls.Config.GetCertificate. When the source has nothing right now,
// for example while the files are being replaced, the route keeps its last
// certificate.
func (c *routeCert) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	cert, err := c.source(c.host)
	if err != nil || cert == nil {
		return c.last.Load(), nil
	}
	c.last.Store(cert)
	return cert, nil
}

// CertDir returns a certificate source reading <host>.crt and <host>.key
// from dir, or nil when dir is empty. It keeps each pair in memory and reads
// it again when a file's modification time changes.
func CertDir(dir string) func(host string) (*tls.Certificate, error) {
	if dir == "" {
		return nil
	}
	d := &certDir{dir: dir, pairs: map[string]*certPair{}}
	return d.get
}

type certDir struct {
	dir string

	mu    sync.Mutex
	pairs map[string]*certPair
}

// certPair is a loaded pair and the modification times it was loaded at.
type certPair struct {
	cert            *tls.Certificate
	certMod, keyMod time.Time
	failing         bool // the files changed but don't load; logged once
}

// get returns the pair on disk. Missing files are an error. Files that don't
// load, such as a new certificate whose key isn't written yet, leave the
// previous pair in use.
func (d *certDir) get(host string) (*tls.Certificate, error) {
	// Hosts are validated lowercase names: no separators.
	if strings.ContainsAny(host, `/\`) || strings.Contains(host, "..") {
		return nil, fmt.Errorf("bad host %q", host)
	}
	certFile, keyFile := filepath.Join(d.dir, host+".crt"), filepath.Join(d.dir, host+".key")

	d.mu.Lock()
	defer d.mu.Unlock()
	prev := d.pairs[host]
	// Before reading, so that a change made meanwhile is seen next time.
	certInfo, certErr := os.Stat(certFile)
	keyInfo, keyErr := os.Stat(keyFile)
	err := errors.Join(certErr, keyErr)
	if err == nil {
		if prev != nil && certInfo.ModTime().Equal(prev.certMod) && keyInfo.ModTime().Equal(prev.keyMod) {
			return prev.cert, nil
		}
		var c tls.Certificate
		if c, err = tls.LoadX509KeyPair(certFile, keyFile); err == nil {
			d.pairs[host] = &certPair{cert: &c, certMod: certInfo.ModTime(), keyMod: keyInfo.ModTime()}
			return &c, nil
		}
	}
	if prev == nil || errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if !prev.failing {
		prev.failing = true
		log.Warn("route certificate reload failed; keeping the previous one", "host", host, "err", err)
	}
	return prev.cert, nil
}
