// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"context"
	"errors"
	"time"
)

var (
	// ErrNoGameAccess is returned when a player may not open a game, or when
	// the project, game or build is unknown to them.
	ErrNoGameAccess = errors.New("no access to this game")

	// ErrBuildNotAvailable is returned when a player may open a game, but the
	// build can't be played.
	ErrBuildNotAvailable = errors.New("build is not available")

	// ErrTicketInvalid is returned for a launch ticket that is unknown,
	// expired, already used or meant for another host.
	ErrTicketInvalid = errors.New("launch ticket is not valid")
)

// GameBuild names one immutable build of a game.
type GameBuild struct {
	ProjectID string
	GameID    string
	Digest    string // 64 lowercase hex characters
}

// GameSession is what a game address stands for. Every distinct value has its
// own address, so no player, build or slot shares browser storage with another.
type GameSession struct {
	Player string // verified subject of the sign-in
	Build  GameBuild
	SlotID string
}

// GameTicket is an issued launch ticket. Only its hash is ever stored.
type GameTicket struct {
	Hash      string
	Label     string // DNS label of the only host that may redeem it
	ExpiresAt time.Time
}

// GameInfo describes a build to its launch page. The game's team supplies it.
type GameInfo struct {
	EntryPoint string
	Title      string
	Controls   []GameControl
}

// GameControl describes one control in plain text.
type GameControl struct {
	Input  string
	Action string
}

// GameAccess decides whether a player may open a build.
type GameAccess interface {
	// CheckGame returns ErrNoGameAccess, ErrBuildNotAvailable, or
	// ErrUnreachable when the deciding service can't be asked. Any error means
	// that the build must not be opened.
	CheckGame(ctx context.Context, player string, build GameBuild) (GameInfo, error)
}

// GameStore persists game addresses and launch tickets.
type GameStore interface {
	// GameLabel returns the DNS label of the session's address. The first call
	// for a session assigns it newLabel; later calls ignore newLabel.
	GameLabel(ctx context.Context, session GameSession, newLabel string) (string, error)
	// AddGameTicket stores t and drops the tickets that have expired at now.
	AddGameTicket(ctx context.Context, t GameTicket, now time.Time) error
	// RedeemGameTicket uses the ticket up and returns the session of its
	// address, in one atomic step: of several simultaneous calls exactly one
	// succeeds. The others, and any call with an unknown or expired ticket or
	// another label, get ErrTicketInvalid.
	RedeemGameTicket(ctx context.Context, hash, label string, now time.Time) (GameSession, error)
}
