// SPDX-License-Identifier: Apache-2.0

// Package crl keeps the current certificate revocation list (RFC 5280) of one
// issuer, read from an HTTPS URL, a file or both.
package crl

import (
	"bytes"
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/failure"
	"github.com/Work-Fort/Pylon/internal/infra/tlsclient"
)

const (
	// DefaultRefresh is how often a list is read again.
	DefaultRefresh = time.Minute
	requestTimeout = 10 * time.Second
	maxBody        = 16 << 20
	// maxClockSkew is how far in the future a list may have been issued.
	maxClockSkew = time.Minute
	// warnEvery limits how often a lasting failure is logged.
	warnEvery = 15 * time.Minute
)

// Classes of failures that only a revocation list has.
const (
	classFile    = "file unreadable"
	classInvalid = "invalid revocation list"
	classFuture  = "revocation list issued in the future"
	classExpired = "revocation list expired"
	classTooOld  = "revocation list too old"
	classOlder   = "revocation list older than the one in use"
)

// Config says where the list of an issuer is.
type Config struct {
	// Name stands for the issuer in the log and in the status.
	Name string
	// Issuers returns the current certificates of the CA. One of them must have
	// signed the list. There are several while the CA moves to a new one, and
	// the list of any of them then covers all certificates of the CA.
	Issuers func() []*x509.Certificate
	// URL and File locate the list, in DER or PEM. With both, the newest valid
	// list counts.
	URL  string
	File string
	// CACertFile is optional and adds to the system roots, for URL.
	CACertFile string
	// Refresh is DefaultRefresh if zero.
	Refresh time.Duration
	// MaxAge bounds the time since the list was issued, besides the list's own
	// NextUpdate. Zero: only NextUpdate counts.
	MaxAge time.Duration
	// Now is time.Now if nil.
	Now func() time.Time
}

// list is one verified revocation list.
type list struct {
	signer     string   // the public key that signed it
	number     *big.Int // nil if it has none
	thisUpdate time.Time
	nextUpdate time.Time
	revoked    map[string]bool // by serial number
}

// List is the current revocation list of one issuer. Until the first valid one
// was read, and again once it is stale, the status of every certificate is
// unknown.
type List struct {
	cfg    Config
	client *http.Client

	mu   sync.RWMutex
	list *list // the newest
	// held has the last list of each key, with l.list. Each key numbers its
	// lists on its own, and what one of them revoked stays revoked.
	held map[string]*list
	// readAt is when a source last had the current list or a newer one.
	readAt time.Time
	// failure is the class of the last sync's error, or "" if it succeeded.
	failure string
	// failures counts the failed syncs.
	failures uint64
}

var _ domain.CertRevocation = (*List)(nil)

// New validates cfg. It doesn't read the list yet.
func New(cfg Config) (*List, error) {
	if cfg.Issuers == nil {
		return nil, errors.New("the issuer of the revocation list is required")
	}
	if cfg.URL == "" && cfg.File == "" {
		return nil, errors.New("a revocation list needs a URL or a file")
	}
	if cfg.Refresh < 0 || cfg.MaxAge < 0 {
		return nil, errors.New("durations of a revocation list must be positive")
	}
	if cfg.Refresh == 0 {
		cfg.Refresh = DefaultRefresh
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	l := &List{cfg: cfg, held: map[string]*list{}}
	if cfg.URL == "" {
		return l, nil
	}
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
		return nil, errors.New("the URL of a revocation list must be an https:// URL without credentials")
	}
	if l.client, err = tlsclient.NewHTTPClientWithCACert(requestTimeout, cfg.CACertFile); err != nil {
		return nil, err
	}
	// A redirect could leave https.
	l.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return l, nil
}

// CheckSerial implements domain.CertRevocation.
func (l *List) CheckSerial(serial *big.Int) error {
	issuers := l.cfg.Issuers()
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.list == nil || serial == nil {
		return domain.ErrRevocationUnknown
	}
	// A revocation is final, however old the list is.
	for _, c := range l.held {
		if c.revoked[serial.String()] {
			return domain.ErrCertRevoked
		}
	}
	if !l.counts(issuers) {
		return domain.ErrRevocationUnknown
	}
	return nil
}

// hasKey reports whether one of issuers has this public key.
func hasKey(issuers []*x509.Certificate, key string) bool {
	return slices.ContainsFunc(issuers, func(c *x509.Certificate) bool { return string(c.RawSubjectPublicKeyInfo) == key })
}

// counts reports whether there is a list that clears certificates now. A key
// that the CA gave up, maybe because it leaked, clears nothing. The caller holds
// mu.
func (l *List) counts(issuers []*x509.Certificate) bool {
	return l.list != nil && hasKey(issuers, l.list.signer) && l.fresh(l.list) == nil
}

// SyncStatus reports how the sync is doing, without reading a source.
func (l *List) SyncStatus() domain.RevocationListStatus {
	issuers := l.cfg.Issuers()
	l.mu.RLock()
	defer l.mu.RUnlock()
	st := domain.RevocationListStatus{Issuer: l.cfg.Name, SyncStatus: domain.SyncStatus{
		LastSync: l.readAt, Failure: l.failure, Failures: l.failures,
	}}
	if l.list != nil {
		st.Fresh, st.NextUpdate = l.counts(issuers), l.list.nextUpdate
	}
	return st
}

// fresh returns why the list doesn't count now, or nil.
func (l *List) fresh(c *list) error {
	now := l.cfg.Now()
	switch {
	case c.thisUpdate.After(now.Add(maxClockSkew)):
		return failure.As(classFuture, errors.New("the revocation list was issued in the future"))
	case !now.Before(c.nextUpdate):
		return failure.As(classExpired, fmt.Errorf("the revocation list expired at %s", c.nextUpdate.Format(time.RFC3339)))
	case l.cfg.MaxAge > 0 && now.Sub(c.thisUpdate) >= l.cfg.MaxAge:
		return failure.As(classTooOld, fmt.Errorf("the revocation list of %s is older than %s", c.thisUpdate.Format(time.RFC3339), l.cfg.MaxAge))
	}
	return nil
}

// Run reads the list until ctx is done.
func (l *List) Run(ctx context.Context) {
	var lastWarn time.Time
	failing := false
	for {
		err := l.Sync(ctx)
		switch {
		case ctx.Err() != nil:
			return
		case err == nil && failing:
			log.Info("revocation list is current again", "issuer", l.cfg.Name)
			failing = false
		case err != nil && (!failing || time.Since(lastWarn) >= warnEvery):
			log.Warn("can't read the current revocation list; client certificates of this issuer are refused while there is no fresh one", "issuer", l.cfg.Name, "err", err)
			failing, lastWarn = true, time.Now()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(l.cfg.Refresh):
		}
	}
}

// errOlder refuses an old copy, which could bring a revoked certificate back.
var errOlder = failure.As(classOlder, errors.New("the revocation list is older than the one in use"))

// Sync reads every source once. A valid list replaces the current one unless
// it is older. The error covers every source that failed, also when another one
// has a valid list. Of two sources, one may lag behind the other.
func (l *List) Sync(ctx context.Context) error {
	cause, err := l.sync(ctx)
	l.mu.Lock()
	defer l.mu.Unlock()
	switch {
	case err == nil:
		l.failure = ""
	case ctx.Err() == nil: // Pylon shutting down says nothing about the list.
		l.failure = failure.Class(cause)
		l.failures++
	}
	return err
}

// sync returns the error that best says what is wrong, and all of them.
func (l *List) sync(ctx context.Context) (cause, all error) {
	var errs []error
	if l.cfg.File != "" {
		errs = append(errs, l.take(readFile(l.cfg.File)))
	}
	if l.cfg.URL != "" {
		errs = append(errs, l.take(l.download(ctx)))
	}
	if len(errs) == 2 {
		for i, err := range errs {
			if errors.Is(err, errOlder) && errs[1-i] == nil {
				return nil, nil
			}
		}
	}
	for _, err := range errs {
		// A source that lags is only the cause if the other one works.
		if err != nil && (cause == nil || errors.Is(cause, errOlder)) {
			cause = err
		}
	}
	return cause, errors.Join(errs...)
}

// take verifies a list that was read and makes it the current one.
func (l *List) take(data []byte, err error) error {
	if err != nil {
		return err
	}
	issuers := l.cfg.Issuers()
	c, err := parse(data, issuers)
	if err != nil {
		return failure.As(classInvalid, err)
	}
	if err := l.fresh(c); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	// Only the time compares lists of different keys: a new key may start its
	// numbers again.
	if l.list != nil && c.thisUpdate.Before(l.list.thisUpdate) {
		return errOlder
	}
	if old := l.held[c.signer]; old != nil && c.number != nil && old.number != nil && c.number.Cmp(old.number) < 0 {
		return errOlder
	}
	maps.DeleteFunc(l.held, func(key string, _ *list) bool { return !hasKey(issuers, key) })
	l.list, l.held[c.signer], l.readAt = c, c, l.cfg.Now()
	return nil
}

func readFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, failure.As(classFile, fmt.Errorf("read revocation list: %w", err))
	}
	defer f.Close()
	data, err := readAll(f)
	if err != nil {
		return nil, failure.As(classFile, err)
	}
	return data, nil
}

func readAll(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxBody+1))
	if err != nil {
		return nil, fmt.Errorf("read revocation list: %w", err)
	}
	if len(data) > maxBody {
		return nil, failure.As(classInvalid, fmt.Errorf("the revocation list exceeds %d bytes", maxBody))
	}
	return data, nil
}

func (l *List) download(ctx context.Context) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, l.cfg.URL, nil)
	if err != nil {
		return nil, errors.New("build request for the revocation list")
	}
	resp, err := l.client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // leaves the address out of the log
		}
		return nil, fmt.Errorf("download revocation list: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, failure.As(failure.Status(resp.StatusCode), fmt.Errorf("download revocation list: status %d", resp.StatusCode))
	}
	return readAll(resp.Body)
}

// parse verifies that data is a complete list that one of issuers signed.
func parse(data []byte, issuers []*x509.Certificate) (*list, error) {
	if block, _ := pem.Decode(data); block != nil {
		if block.Type != "X509 CRL" {
			return nil, fmt.Errorf("the revocation list is a PEM block of type %q, not X509 CRL", block.Type)
		}
		data = block.Bytes
	}
	crl, err := x509.ParseRevocationList(data)
	if err != nil {
		return nil, fmt.Errorf("parse revocation list: %w", err)
	}
	signer, err := findSigner(crl, issuers)
	if err != nil {
		return nil, err
	}
	if crl.ThisUpdate.IsZero() || crl.NextUpdate.IsZero() {
		return nil, errors.New("the revocation list has no update times")
	}
	if err := checkExtensions(crl.Extensions); err != nil {
		return nil, err
	}
	c := &list{signer: string(signer.RawSubjectPublicKeyInfo), number: crl.Number, thisUpdate: crl.ThisUpdate, nextUpdate: crl.NextUpdate, revoked: make(map[string]bool, len(crl.RevokedCertificateEntries))}
	for _, e := range crl.RevokedCertificateEntries {
		for _, ext := range e.Extensions {
			if ext.Critical {
				// Such as the certificate issuer of an indirect list.
				return nil, fmt.Errorf("the revocation list has an entry with the unsupported critical extension %s", ext.Id)
			}
		}
		c.revoked[e.SerialNumber.String()] = true
	}
	return c, nil
}

// findSigner returns the one of issuers that signed crl. A CA may keep its name
// with a new key.
func findSigner(crl *x509.RevocationList, issuers []*x509.Certificate) (*x509.Certificate, error) {
	err := errors.New("the revocation list is from another issuer")
	for _, c := range issuers {
		if !bytes.Equal(crl.RawIssuer, c.RawSubject) {
			continue
		}
		sigErr := crl.CheckSignatureFrom(c)
		if sigErr == nil {
			return c, nil
		}
		err = fmt.Errorf("verify revocation list: %w", sigErr)
	}
	return nil, err
}

var (
	oidDeltaCRL          = asn1.ObjectIdentifier{2, 5, 29, 27}
	oidDistributionPoint = asn1.ObjectIdentifier{2, 5, 29, 28}
)

// distributionPoint is the IssuingDistributionPoint of RFC 5280, 5.2.5.
type distributionPoint struct {
	Name               asn1.RawValue  `asn1:"optional,tag:0"`
	OnlyUserCerts      bool           `asn1:"optional,tag:1"`
	OnlyCACerts        bool           `asn1:"optional,tag:2"`
	OnlySomeReasons    asn1.BitString `asn1:"optional,tag:3"`
	Indirect           bool           `asn1:"optional,tag:4"`
	OnlyAttributeCerts bool           `asn1:"optional,tag:5"`
}

// checkExtensions refuses a list that leaves out revoked client certificates of
// the issuer, or that may, because it has a critical extension unknown here.
func checkExtensions(exts []pkix.Extension) error {
	for _, ext := range exts {
		switch {
		case ext.Id.Equal(oidDeltaCRL):
			return errors.New("the revocation list is only a delta")
		case ext.Id.Equal(oidDistributionPoint):
			var dp distributionPoint
			if rest, err := asn1.Unmarshal(ext.Value, &dp); err != nil || len(rest) > 0 {
				return errors.New("the revocation list has a malformed distribution point")
			}
			if dp.OnlyCACerts || dp.OnlyAttributeCerts || dp.Indirect || dp.OnlySomeReasons.BitLength > 0 {
				return errors.New("the revocation list doesn't cover all client certificates of the issuer")
			}
		case ext.Critical:
			return fmt.Errorf("the revocation list has the unsupported critical extension %s", ext.Id)
		}
	}
	return nil
}
