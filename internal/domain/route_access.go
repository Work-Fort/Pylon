// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"context"
	"time"
)

// RouteTicket is a single-use ticket that opens a session on a ticket route.
// Only its hash is ever stored.
type RouteTicket struct {
	Hash      string
	RouteID   string
	Host      string // the only host that may redeem it
	User      string // verified subject of the sign-in
	Pin       string // digest of the test build to serve, or empty for the route's build
	State     AppStateRef
	ExpiresAt time.Time
}

// AppStateRef names the stored app state that a launch may load and write. It
// is recorded at launch, never taken from what the app sends.
type AppStateRef struct {
	Digest string // build that was launched, or empty for a service
	SlotID string // empty: the launch has no app state
}

// RouteSession lets one user's browser use a ticket route. Only the hash of
// its token is ever stored.
type RouteSession struct {
	Hash      string
	RouteID   string
	Host      string // the only host it is valid on
	User      string
	Pin       string // see RouteTicket
	State     AppStateRef
	ExpiresAt time.Time
	UsedAt    time.Time // last stored use; see UseRouteSession
}

// RouteTicketStore persists the tickets and sessions of ticket routes.
type RouteTicketStore interface {
	// AddRouteTicket stores t and drops what has expired at now.
	AddRouteTicket(ctx context.Context, t RouteTicket, now time.Time) error
	// GetRouteTicket returns a ticket without using it up, or ErrNotFound when
	// it is unknown, expired, or for another route or host.
	GetRouteTicket(ctx context.Context, hash, routeID, host string, now time.Time) (RouteTicket, error)
	// RedeemRouteTicket uses the ticket up and stores the session s in one
	// atomic step, ending the session with the hash replaces, if any. The
	// ticket must be for the route, host and user of s. Of several
	// simultaneous calls exactly one succeeds; the others get ErrNotFound.
	RedeemRouteTicket(ctx context.Context, ticketHash string, s RouteSession, replaces string, now time.Time) error
	// GetRouteSession returns ErrNotFound for a session that is unknown,
	// expired, or for another route or host.
	GetRouteSession(ctx context.Context, hash, routeID, host string, now time.Time) (RouteSession, error)
	// UseRouteSession records that the session was used at now. An earlier time
	// than the recorded one, or an unknown session, changes nothing.
	UseRouteSession(ctx context.Context, hash string, now time.Time) error
	// EndRouteSessions ends every session of user and drops their unused
	// tickets.
	EndRouteSessions(ctx context.Context, user string) error
}
