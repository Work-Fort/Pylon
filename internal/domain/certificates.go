// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Certificate sources of pylon.v1 ListenerCertificate.source.
const (
	CertificatePublic   = "public"
	CertificateInternal = "internal"
)

// DNSProviderRoute53 is the public DNS provider that writes to Amazon Route 53.
const DNSProviderRoute53 = "route53"

// CertificateSettings are the runtime settings of route certificates and host
// names.
type CertificateSettings struct {
	// InternalDirectory is the ACME directory URL of the installation's own
	// CA. Empty: no internal certificates.
	InternalDirectory string
	// InternalKeyID is the key ID of the External Account Binding at the
	// internal CA. Empty: the CA needs none. Its HMAC key is in the secret file.
	InternalKeyID string
	// PublicEnabled is the switch for public certificates.
	PublicEnabled bool
	// PublicDirectory is the ACME directory URL of the public CA.
	PublicDirectory string
	// PublicDNSProvider writes the DNS records that answer the public CA:
	// DNSProviderRoute53, or empty for none.
	PublicDNSProvider string
	// PublicDNSZoneID is the provider's ID of the zone to write them in.
	PublicDNSZoneID string
	// PublicNamesPerWeek is how many new public names each project may take in
	// seven days.
	PublicNamesPerWeek int
	// CheckHTTPNames also limits plain http routes to granted host names. Off,
	// only https and tls routes are.
	CheckHTTPNames bool

	// Revision starts at 1 and increases with every change. The store sets it.
	Revision int64
	// UpdatedAt is when the settings last changed, or zero when that isn't
	// known. The store sets it.
	UpdatedAt time.Time
}

// HostGrant lets a project use a host name suffix: that name itself and every
// name below it.
type HostGrant struct {
	ProjectID string
	Suffix    string
	// Sources are the certificate sources allowed for these names, sorted:
	// CertificateInternal, CertificatePublic or both.
	Sources []string
}

// UnderSuffix reports whether host is suffix or a name below it.
func UnderSuffix(host, suffix string) bool {
	return host == suffix || strings.HasSuffix(host, "."+suffix)
}

// ExposedNamesError reports that names would stop being internal while a grant
// allows public certificates for them.
type ExposedNamesError struct {
	Suffix string    // the internal suffix
	Grant  HostGrant // the first such grant
}

func (e *ExposedNamesError) Error() string {
	return fmt.Sprintf("project %s may use public certificates under %s", e.Grant.ProjectID, e.Suffix)
}

// CheckInternalSuffixRemoval returns an ExposedNamesError when a grant with
// CertificatePublic covers a name that only suffix keeps internal. Public CAs
// publish every name they certify, and that can't be undone. internal may
// include suffix.
func CheckInternalSuffixRemoval(suffix string, internal []string, grants []HostGrant) error {
	for _, g := range grants {
		if !slices.Contains(g.Sources, CertificatePublic) {
			continue
		}
		both := g.Suffix // the names under both are those under the longer one
		if UnderSuffix(suffix, g.Suffix) {
			both = suffix
		} else if !UnderSuffix(g.Suffix, suffix) {
			continue
		}
		if !slices.ContainsFunc(internal, func(s string) bool { return s != suffix && UnderSuffix(both, s) }) {
			return &ExposedNamesError{Suffix: suffix, Grant: g}
		}
	}
	return nil
}

// RouteCertificate is the stored certificate of one host name, and how its
// last order went.
type RouteCertificate struct {
	Host string
	// Source issued Chain. Empty while there is no certificate.
	Source string
	// Chain is the PEM chain, leaf first.
	Chain string
	// SealedKey is the encrypted private key.
	SealedKey []byte
	NotBefore time.Time
	NotAfter  time.Time

	// OrderSource is the source of the last order, which the fields below are
	// about.
	OrderSource string
	// LastError says why the last order failed, for people. Empty when it
	// didn't.
	LastError string
	// Denied reports that the CA refused the name, not that something broke.
	Denied bool
	// Failures counts the orders that failed since the last good one.
	Failures int
	// NextAttempt is when to order again after a failure.
	NextAttempt time.Time
}

// CertificateName is a host name that needs a certificate.
type CertificateName struct {
	Host   string
	Source string
	// Routes are the enabled routes on the host.
	Routes []RouteRef
}

// RouteRef names a route and its project.
type RouteRef struct{ ID, ProjectID string }

// CertificateExpiry is when the certificate of a route expires.
type CertificateExpiry struct {
	Route    RouteRef
	NotAfter time.Time
}

// CertificateState is what a route shows about its certificate.
type CertificateState struct {
	// NotAfter is zero while there is no certificate.
	NotAfter  time.Time
	Source    string
	LastError string
	Denied    bool
}

// HostNameStore persists the settings of route certificates and the host names
// each project may use.
type HostNameStore interface {
	GetCertificateSettings(ctx context.Context) (CertificateSettings, error)
	// UpdateCertificateSettings stores what change makes of the current settings
	// and returns the result. Nothing else writes them meanwhile. An error of
	// change is returned as is and leaves them alone, and so does a change that
	// changes nothing. change must not use the store.
	UpdateCertificateSettings(ctx context.Context, change func(*CertificateSettings) error) (CertificateSettings, error)

	// ListInternalSuffixes returns the suffixes whose names never go to a
	// public CA, sorted.
	ListInternalSuffixes(ctx context.Context) ([]string, error)
	AddInternalSuffix(ctx context.Context, suffix string) error
	// DeleteInternalSuffix returns ErrNotFound for an unknown suffix, and the
	// error of CheckInternalSuffixRemoval, removing nothing, if there is one.
	// Nothing else writes suffixes or grants meanwhile.
	DeleteInternalSuffix(ctx context.Context, suffix string) error

	// ListHostGrants returns every grant by project and suffix.
	ListHostGrants(ctx context.Context) ([]HostGrant, error)
	// PutHostGrant adds a grant or replaces its Sources. Unless check is nil, it
	// gets the Sources stored now, none for a new grant, and nothing else writes
	// them meanwhile. An error of check is returned as is and stores nothing.
	// check must not use the store.
	PutHostGrant(ctx context.Context, g HostGrant, check func(stored []string) error) error
	// DeleteHostGrant returns ErrNotFound for an unknown grant.
	DeleteHostGrant(ctx context.Context, projectID, suffix string) error
}

// PublicNameTake counts Host as a public name of a route's project, unless it
// is one already.
type PublicNameTake struct {
	Host string
	// Limit is how many names the project may take after Since.
	Limit int
	Since time.Time
	At    time.Time
}

// PublicNameLimitError reports that a project took all the public names it may.
type PublicNameLimitError struct {
	// Oldest is when it took the first of those that count.
	Oldest time.Time
}

func (e *PublicNameLimitError) Error() string { return "public name limit reached" }

// CertificateStore persists route certificates and ACME accounts.
type CertificateStore interface {
	HostNameStore

	ListRouteCertificates(ctx context.Context) ([]RouteCertificate, error)
	// LockRouteCertificate takes the order lock of a host for holder until the
	// given time, and returns what is stored now. It reports false while another
	// holder has the lock. Pylon instances sharing the store share the locks.
	LockRouteCertificate(ctx context.Context, host, holder string, now, until time.Time) (RouteCertificate, bool, error)
	// SetCertificateChallenge stores the digest that answers the CA's
	// tls-alpn-01 challenge for a host, so that every instance can answer. It
	// returns ErrConflict when holder no longer has the lock.
	SetCertificateChallenge(ctx context.Context, host, holder string, digest []byte) error
	// GetCertificateChallenge returns ErrNotFound when no order of the host waits
	// for an answer.
	GetCertificateChallenge(ctx context.Context, host string, now time.Time) ([]byte, error)
	// FinishRouteCertificate stores how an order ended and frees its lock. It
	// returns ErrConflict, changing nothing, when holder no longer has the lock.
	FinishRouteCertificate(ctx context.Context, c RouteCertificate, holder string) error
	// UnlockRouteCertificate frees the lock without a result.
	UnlockRouteCertificate(ctx context.Context, host, holder string) error

	// AddACMEAccount stores the encrypted key of the account at a directory,
	// unless there is one, and returns the stored one.
	AddACMEAccount(ctx context.Context, directory, keyID string, sealedKey []byte) ([]byte, error)
	// GetACMEAccount returns ErrNotFound when there is no account yet.
	GetACMEAccount(ctx context.Context, directory, keyID string) ([]byte, error)

	// CertificateKeyCheck stores check, unless there is one, and returns the
	// stored one. It tells whether the encryption key is still the same.
	CertificateKeyCheck(ctx context.Context, check []byte) ([]byte, error)
}
