// SPDX-License-Identifier: Apache-2.0
package applaunch

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/Work-Fort/Pylon/internal/domain"
)

const (
	ticketTTL = 60 * time.Second

	labelBytes  = 20 // 160 bits
	labelLength = 32 // of labelBytes in base32

	// A user may start rateLimit apps per rateWindow.
	rateLimit  = 10
	rateWindow = time.Minute
)

// ErrRateLimited is returned when a user starts too many apps.
var ErrRateLimited = errors.New("too many launches")

// Launcher issues and redeems launch tickets.
type Launcher struct {
	domain string
	store  domain.AppLaunchStore
	access domain.AppAccess
	now    func() time.Time

	mu       sync.Mutex
	launches map[string][]time.Time // by user, oldest first, within rateWindow
	pruned   time.Time
}

// Launch says where to open an app. Never log its ticket or a URL with it.
type Launch struct {
	Origin    string // https://<label>.<Domain>
	Ticket    string
	Domain    string
	ExpiresAt time.Time
}

// URL returns the address of the launch page at path, with the ticket in the
// fragment.
func (l Launch) URL(path string) string { return l.Origin + path + "#" + l.Ticket }

// New returns a Launcher for app addresses under originDomain, which must have
// passed CheckDomain. It refuses to work without an access check. now is
// time.Now when nil.
func New(originDomain string, store domain.AppLaunchStore, access domain.AppAccess, now func() time.Time) (*Launcher, error) {
	if access == nil {
		return nil, errors.New("starting apps needs an access check, and this version of Pylon has none yet")
	}
	if now == nil {
		now = time.Now
	}
	return &Launcher{
		domain: originDomain, store: store, access: access, now: now,
		launches: map[string][]time.Time{},
	}, nil
}

// Launch issues a ticket for the session's own address, after checking that
// the user may open the build.
func (l *Launcher) Launch(ctx context.Context, session domain.AppSession) (Launch, error) {
	if !l.allow(session.User) {
		return Launch{}, ErrRateLimited
	}
	if _, err := l.access.CheckApp(ctx, session.User, session.Build); err != nil {
		return Launch{}, fmt.Errorf("check access: %w", err)
	}
	label, err := l.store.AppLabel(ctx, session, newLabel())
	if err != nil {
		return Launch{}, err
	}
	ticket, now := newTicket(), l.now()
	expires := now.Add(ticketTTL)
	if err := l.store.AddAppTicket(ctx, domain.AppTicket{Hash: hashTicket(ticket), Label: label, ExpiresAt: expires}, now); err != nil {
		return Launch{}, err
	}
	return Launch{
		Origin:    "https://" + label + "." + l.domain,
		Ticket:    ticket,
		Domain:    l.domain,
		ExpiresAt: expires,
	}, nil
}

// Redeem uses up a ticket presented on host, a host name without a port, and
// returns the session it opens. It returns domain.ErrTicketInvalid for any
// ticket that doesn't work there.
func (l *Launcher) Redeem(ctx context.Context, host, ticket string) (domain.AppSession, error) {
	label, ok := strings.CutSuffix(strings.ToLower(host), "."+l.domain)
	if !ok {
		return domain.AppSession{}, domain.ErrTicketInvalid
	}
	return l.store.RedeemAppTicket(ctx, hashTicket(ticket), label, l.now())
}

// allow counts a launch by user and reports whether it is within the limit.
// Refused launches don't count.
func (l *Launcher) allow(user string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	cutoff := now.Add(-rateWindow)
	if !l.pruned.After(cutoff) {
		for u, times := range l.launches {
			if !times[len(times)-1].After(cutoff) {
				delete(l.launches, u)
			}
		}
		l.pruned = now
	}
	times := l.launches[user]
	for len(times) > 0 && !times[0].After(cutoff) {
		times = times[1:]
	}
	if len(times) >= rateLimit {
		return false
	}
	l.launches[user] = append(times, now)
	return true
}

func newLabel() string {
	b := make([]byte, labelBytes)
	rand.Read(b) //nolint:errcheck // never fails
	return strings.ToLower(base32.StdEncoding.EncodeToString(b))
}

func newTicket() string {
	b := make([]byte, 32)
	rand.Read(b) //nolint:errcheck // never fails
	return base64.RawURLEncoding.EncodeToString(b)
}

func hashTicket(ticket string) string {
	sum := sha256.Sum256([]byte(ticket))
	return hex.EncodeToString(sum[:])
}
