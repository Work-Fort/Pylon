// SPDX-License-Identifier: Apache-2.0
package certs

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"sync"
	"time"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Pylon/internal/domain"
)

const (
	// checkInterval is how often the manager looks for certificates that are due
	// and for what other instances and the pylon command changed.
	checkInterval = 30 * time.Second
	// orderTimeout bounds an order. The lock outlives it, so that no two
	// instances order for a host at once.
	orderTimeout   = 4 * time.Minute
	lockTimeout    = orderTimeout + time.Minute
	cleanupTimeout = 30 * time.Second
	// A failed order is tried again after firstRetry, then after twice as long
	// each time, up to maxRetry. Public CAs allow few failures per hour.
	firstRetry       = time.Minute
	firstRetryPublic = 15 * time.Minute
	maxRetry         = time.Hour
	parallelOrders   = 4
)

// Config configures a Manager.
type Config struct {
	Store   domain.CertificateStore
	Secrets *Secrets
	// HTTPClient talks to the CAs. Nil: http.DefaultClient.
	HTTPClient *http.Client
	// DNS returns what answers the challenges of public certificates with these
	// settings, or nil when they name none. A nil DNS does so always.
	DNS func(domain.CertificateSettings) DNSProvider
	// Now is the clock. Nil: time.Now.
	Now func() time.Time
}

// Manager gets and renews the certificates of route hosts.
type Manager struct {
	cfg    Config
	log    *log.Logger
	holder string // names this instance in locks
	wake   chan struct{}

	mu     sync.Mutex
	wanted []domain.CertificateName
	held   map[string]*heldCert
	busy   map[string]bool // hosts with an order running here
}

// heldCert is a stored certificate, ready to serve.
type heldCert struct {
	rec  domain.RouteCertificate
	cert *tls.Certificate // nil: none, or it can't be used
}

// New returns a Manager holding the stored certificates. Run renews them. It
// fails when the store was written with another encryption key.
func New(ctx context.Context, cfg Config) (*Manager, error) {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if err := cfg.Secrets.check(ctx, cfg.Store); err != nil {
		return nil, err
	}
	id := make([]byte, 8)
	rand.Read(id) //nolint:errcheck // never fails
	m := &Manager{
		cfg: cfg, log: log.Default(), holder: hex.EncodeToString(id), wake: make(chan struct{}, 1),
		held: map[string]*heldCert{}, busy: map[string]bool{},
	}
	if _, err := m.refresh(ctx); err != nil {
		return nil, err
	}
	return m, nil
}

// Want sets the hosts to have certificates for. It doesn't wait for them.
func (m *Manager) Want(names []domain.CertificateName) {
	m.mu.Lock()
	same := reflect.DeepEqual(m.wanted, names)
	m.wanted = names
	m.mu.Unlock()
	if !same {
		m.kick()
	}
}

func (m *Manager) kick() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// Certificate returns the certificate to serve for a host, from memory. An
// expired one is an error.
func (m *Manager) Certificate(host string) (*tls.Certificate, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if h := m.held[host]; h.usable(m.cfg.Now()) {
		return h.cert, nil
	}
	return nil, fmt.Errorf("no certificate for %s", host)
}

func (h *heldCert) usable(now time.Time) bool {
	return h != nil && h.cert != nil && now.Before(h.rec.NotAfter)
}

// State returns the state of the certificate of a host whose routes ask for
// source.
func (m *Manager) State(host, source string) domain.CertificateState {
	m.mu.Lock()
	defer m.mu.Unlock()
	h := m.held[host]
	st := domain.CertificateState{Source: source}
	if h == nil {
		return st
	}
	if h.cert != nil {
		st.NotAfter, st.Source = h.rec.NotAfter, h.rec.Source
	}
	if h.rec.OrderSource == source {
		st.LastError, st.Denied = h.rec.LastError, h.rec.Denied
	}
	return st
}

// Expiries lists the enabled routes that have a certificate, also an expired
// one.
func (m *Manager) Expiries() []domain.CertificateExpiry {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []domain.CertificateExpiry
	for _, n := range m.wanted {
		h := m.held[n.Host]
		if h == nil || h.rec.NotAfter.IsZero() {
			continue
		}
		for _, r := range n.Routes {
			out = append(out, domain.CertificateExpiry{Route: r, NotAfter: h.rec.NotAfter})
		}
	}
	return out
}

// Challenge returns the certificate that answers the CA's tls-alpn-01
// challenge for a host. Only a host with an open order has one.
func (m *Manager) Challenge(ctx context.Context, host string) (*tls.Certificate, error) {
	digest, err := m.cfg.Store.GetCertificateChallenge(ctx, host, m.cfg.Now())
	if err != nil {
		return nil, err
	}
	return challengeCert(host, digest)
}

// Run orders and renews certificates until ctx ends, and returns when its
// orders have stopped. It calls changed, never twice at once, when routes may
// have to start, stop or show something else, and again at the next look if
// that fails.
func (m *Manager) Run(ctx context.Context, changed func() error) {
	var orders sync.WaitGroup
	defer orders.Wait()
	slots := make(chan struct{}, parallelOrders)
	tick := time.NewTicker(checkInterval)
	defer tick.Stop()
	rules := m.rules(ctx)
	update := false // changed has something to do
	for {
		news, err := m.refresh(ctx)
		update = update || news
		if err != nil && ctx.Err() == nil {
			m.log.Error("read route certificates", "err", err)
		}
		if now := m.rules(ctx); ctx.Err() == nil && !reflect.DeepEqual(rules, now) {
			rules, update = now, true
		}
		if update {
			if err := changed(); err == nil {
				update = false
			} else if ctx.Err() == nil {
				m.log.Error("apply routes; trying again soon", "err", err)
			}
		}
		for _, n := range m.due() {
			orders.Go(func() {
				stored := false
				defer func() {
					m.done(n.Host)
					// Otherwise the host is still due: look again at the next
					// tick, not at once and over and over.
					if stored {
						m.kick()
					}
				}()
				select {
				case slots <- struct{}{}:
					defer func() { <-slots }()
				case <-ctx.Done():
					return
				}
				stored = m.renew(ctx, n)
			})
		}
		select {
		case <-ctx.Done():
			return
		case <-m.wake:
		case <-tick.C:
		}
	}
}

// nameRules is what decides which names routes may use.
type nameRules struct {
	settings domain.CertificateSettings
	internal []string
	grants   []domain.HostGrant
}

func (m *Manager) rules(ctx context.Context) nameRules {
	var r nameRules
	var err1, err2, err3 error
	r.settings, err1 = m.cfg.Store.GetCertificateSettings(ctx)
	r.internal, err2 = m.cfg.Store.ListInternalSuffixes(ctx)
	r.grants, err3 = m.cfg.Store.ListHostGrants(ctx)
	if err := errors.Join(err1, err2, err3); err != nil && ctx.Err() == nil {
		m.log.Error("read host name rules", "err", err)
	}
	return r
}

// refresh reads the stored certificates, which other instances write too. It
// reports whether anything a route shows or serves changed.
func (m *Manager) refresh(ctx context.Context) (bool, error) {
	recs, err := m.cfg.Store.ListRouteCertificates(ctx)
	if err != nil {
		return false, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	changed := false
	now := m.cfg.Now()
	for _, rec := range recs {
		prev := m.held[rec.Host]
		h := &heldCert{rec: rec}
		switch {
		case prev != nil && prev.rec.Chain == rec.Chain && bytes.Equal(prev.rec.SealedKey, rec.SealedKey):
			h.cert = prev.cert
		case rec.Chain != "":
			if h.cert, err = m.load(rec); err != nil {
				m.log.Error("stored route certificate can't be used", "host", rec.Host, "err", err)
			}
		}
		if h.cert != nil && !h.usable(now) {
			h.cert = nil // expired: the route has none now
		}
		if prev == nil || prev.cert != h.cert || prev.rec.LastError != rec.LastError || prev.rec.Denied != rec.Denied {
			changed = true
		}
		m.held[rec.Host] = h
	}
	return changed, nil
}

func keyContext(host string) string { return "route certificate " + host }

func (m *Manager) load(rec domain.RouteCertificate) (*tls.Certificate, error) {
	der, err := m.cfg.Secrets.open(rec.SealedKey, keyContext(rec.Host))
	if err != nil {
		return nil, fmt.Errorf("key %w", err)
	}
	key, err := parseKey(der)
	if err != nil {
		return nil, err
	}
	c := &tls.Certificate{PrivateKey: key}
	for rest := []byte(rec.Chain); ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		c.Certificate = append(c.Certificate, block.Bytes)
	}
	if len(c.Certificate) == 0 {
		return nil, errors.New("stored chain is damaged")
	}
	if c.Leaf, err = x509.ParseCertificate(c.Certificate[0]); err != nil {
		return nil, errors.New("stored chain is damaged")
	}
	return c, nil
}

// renewAt is two thirds into the lifetime of a certificate.
func renewAt(notBefore, notAfter time.Time) time.Time {
	return notBefore.Add(notAfter.Sub(notBefore) / 3 * 2)
}

// check refuses a new certificate that can't be used now or would be due for
// renewal at once: storing it would order the next one right away, forever.
func (c *issued) check(now time.Time) error {
	what := ""
	switch {
	case now.Before(c.leaf.NotBefore):
		what = "isn't valid yet"
	case !now.Before(c.leaf.NotAfter):
		what = "has already expired"
	case !now.Before(renewAt(c.leaf.NotBefore, c.leaf.NotAfter)):
		what = "is already due for renewal"
	default:
		return nil
	}
	return failed("The certificate authority answered with a certificate that "+what+".",
		fmt.Errorf("new certificate %s: valid from %s to %s", what, c.leaf.NotBefore.Format(time.RFC3339), c.leaf.NotAfter.Format(time.RFC3339)))
}

// needsOrder reports whether to order a certificate from source now.
func (h *heldCert) needsOrder(source string, now time.Time) bool {
	if h == nil {
		return true
	}
	if h.rec.OrderSource == source && now.Before(h.rec.NextAttempt) {
		return false
	}
	return !h.usable(now) || h.rec.Source != source || !now.Before(renewAt(h.rec.NotBefore, h.rec.NotAfter))
}

// due returns the wanted hosts that need an order and marks them busy.
func (m *Manager) due() []domain.CertificateName {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.cfg.Now()
	var out []domain.CertificateName
	for _, n := range m.wanted {
		if !m.busy[n.Host] && m.held[n.Host].needsOrder(n.Source, now) {
			m.busy[n.Host] = true
			out = append(out, n)
		}
	}
	return out
}

func (m *Manager) done(host string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.busy, host)
}

// renew orders a certificate for a host and stores how that went. It reports
// whether the store has news about the host.
func (m *Manager) renew(ctx context.Context, n domain.CertificateName) bool {
	now := m.cfg.Now()
	rec, ok, err := m.cfg.Store.LockRouteCertificate(ctx, n.Host, m.holder, now, now.Add(lockTimeout))
	if err != nil {
		if ctx.Err() == nil {
			m.log.Error("lock route certificate", "host", n.Host, "err", err)
		}
		return false
	}
	if !ok {
		return false // another instance is at it
	}
	// Writes after this must happen also while Pylon stops.
	free := context.WithoutCancel(ctx)
	h := &heldCert{rec: rec}
	if rec.Chain != "" {
		h.cert, _ = m.load(rec) //nolint:errcheck // refresh logs it
	}
	// Another instance may have finished since the last refresh.
	if !m.wants(n) || !h.needsOrder(n.Source, now) {
		if err := m.cfg.Store.UnlockRouteCertificate(free, n.Host, m.holder); err != nil {
			m.log.Error("unlock route certificate", "host", n.Host, "err", err)
			return false
		}
		return true
	}

	octx, cancel := context.WithTimeout(ctx, orderTimeout)
	defer cancel()
	c, err := m.order(octx, n.Host, n.Source, m.holder)
	if ctx.Err() != nil && err != nil {
		if err := m.cfg.Store.UnlockRouteCertificate(free, n.Host, m.holder); err != nil {
			m.log.Error("unlock route certificate", "host", n.Host, "err", err)
		}
		return false
	}
	if err == nil {
		err = c.check(m.cfg.Now())
	}
	if err == nil {
		err = m.fill(&rec, c)
	}
	if rec.OrderSource != n.Source {
		rec.Failures = 0
	}
	rec.OrderSource = n.Source
	if err != nil {
		m.fail(&rec, n, err)
	} else {
		rec.Source, rec.LastError, rec.Denied, rec.Failures, rec.NextAttempt = n.Source, "", false, 0, time.Time{}
		m.log.Info("route certificate issued", "host", n.Host, "source", n.Source, "not_after", rec.NotAfter)
	}
	if err := m.cfg.Store.FinishRouteCertificate(free, rec, m.holder); err != nil {
		m.log.Error("store route certificate", "host", n.Host, "err", err)
		return false
	}
	return true
}

// wants reports whether the host still needs a certificate from that source.
func (m *Manager) wants(n domain.CertificateName) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.ContainsFunc(m.wanted, func(o domain.CertificateName) bool { return o.Host == n.Host && o.Source == n.Source })
}

func (m *Manager) fill(rec *domain.RouteCertificate, c *issued) error {
	der, err := x509.MarshalPKCS8PrivateKey(c.key)
	if err != nil {
		return failed("Pylon couldn't store the key.", err)
	}
	rec.Chain, rec.SealedKey = pemChain(c.chain), m.cfg.Secrets.seal(der, keyContext(rec.Host))
	rec.NotBefore, rec.NotAfter = c.leaf.NotBefore, c.leaf.NotAfter
	return nil
}

func (m *Manager) fail(rec *domain.RouteCertificate, n domain.CertificateName, err error) {
	rec.LastError, rec.Denied = "Pylon couldn't get a certificate.", false
	cause := err
	var oe *orderError
	if errors.As(err, &oe) {
		rec.LastError, rec.Denied = oe.message, oe.denied
		if oe.cause != nil {
			cause = oe.cause
		}
	}
	wait := firstRetry
	if n.Source == domain.CertificatePublic {
		wait = firstRetryPublic
	}
	wait = min(wait<<min(rec.Failures, 10), maxRetry)
	rec.Failures++
	rec.NextAttempt = m.cfg.Now().Add(wait)
	m.log.Warn("route certificate order failed", "host", n.Host, "source", n.Source, "denied", rec.Denied, "retry_in", wait, "err", cause)
}
