// SPDX-License-Identifier: Apache-2.0
package arcade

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

	// A player may start rateLimit games per rateWindow.
	rateLimit  = 10
	rateWindow = time.Minute
)

// ErrRateLimited is returned when a player starts too many games.
var ErrRateLimited = errors.New("too many launches")

// Launcher issues and redeems launch tickets.
type Launcher struct {
	domain string
	store  domain.GameStore
	access domain.GameAccess
	now    func() time.Time

	mu       sync.Mutex
	launches map[string][]time.Time // by player, oldest first, within rateWindow
	pruned   time.Time
}

// Launch says where to open a game. URL carries the ticket: never log it.
type Launch struct {
	URL       string
	Domain    string
	ExpiresAt time.Time
}

// New returns a Launcher for game addresses under gamesDomain, which must have
// passed CheckDomain. It refuses to work without an access check. now is
// time.Now when nil.
func New(gamesDomain string, store domain.GameStore, access domain.GameAccess, now func() time.Time) (*Launcher, error) {
	if access == nil {
		return nil, errors.New("starting games needs an access check, and this version of Pylon has none yet")
	}
	if now == nil {
		now = time.Now
	}
	return &Launcher{
		domain: gamesDomain, store: store, access: access, now: now,
		launches: map[string][]time.Time{},
	}, nil
}

// Launch issues a ticket for the session's own address, after checking that
// the player may open the build.
func (l *Launcher) Launch(ctx context.Context, session domain.GameSession) (Launch, error) {
	if !l.allow(session.Player) {
		return Launch{}, ErrRateLimited
	}
	if _, err := l.access.CheckGame(ctx, session.Player, session.Build); err != nil {
		return Launch{}, fmt.Errorf("check access: %w", err)
	}
	label, err := l.store.GameLabel(ctx, session, newLabel())
	if err != nil {
		return Launch{}, err
	}
	ticket, now := newTicket(), l.now()
	expires := now.Add(ticketTTL)
	if err := l.store.AddGameTicket(ctx, domain.GameTicket{Hash: hashTicket(ticket), Label: label, ExpiresAt: expires}, now); err != nil {
		return Launch{}, err
	}
	return Launch{
		URL:       "https://" + label + "." + l.domain + "/#" + ticket,
		Domain:    l.domain,
		ExpiresAt: expires,
	}, nil
}

// Redeem uses up a ticket presented on host, a host name without a port, and
// returns the session it opens. It returns domain.ErrTicketInvalid for any
// ticket that doesn't work there.
func (l *Launcher) Redeem(ctx context.Context, host, ticket string) (domain.GameSession, error) {
	label, ok := strings.CutSuffix(strings.ToLower(host), "."+l.domain)
	if !ok {
		return domain.GameSession{}, domain.ErrTicketInvalid
	}
	return l.store.RedeemGameTicket(ctx, hashTicket(ticket), label, l.now())
}

// allow counts a launch by player and reports whether it is within the limit.
// Refused launches don't count.
func (l *Launcher) allow(player string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	cutoff := now.Add(-rateWindow)
	if !l.pruned.After(cutoff) {
		for p, times := range l.launches {
			if !times[len(times)-1].After(cutoff) {
				delete(l.launches, p)
			}
		}
		l.pruned = now
	}
	times := l.launches[player]
	for len(times) > 0 && !times[0].After(cutoff) {
		times = times[1:]
	}
	if len(times) >= rateLimit {
		return false
	}
	l.launches[player] = append(times, now)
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
