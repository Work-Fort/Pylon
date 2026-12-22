// SPDX-License-Identifier: Apache-2.0
package sqlite_test

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/Work-Fort/Pylon/internal/domain"
)

func TestAddGameTicketDropsExpired(t *testing.T) {
	ctx, path := context.Background(), filepath.Join(t.TempDir(), "pylon.db")
	store := open(t, path)
	start := time.Unix(1_800_000_000, 0)
	for i, hash := range []string{"old", "live", "new"} {
		now := start.Add(time.Duration(i) * 30 * time.Second)
		if err := store.AddGameTicket(ctx, domain.GameTicket{Hash: hash, Label: "l", ExpiresAt: now.Add(time.Minute)}, now); err != nil {
			t.Fatal(err)
		}
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var got string
	if err := db.QueryRow(`SELECT group_concat(ticket_hash) FROM (SELECT ticket_hash FROM game_tickets ORDER BY expires_at)`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != "live,new" {
		t.Fatalf("stored tickets = %q, want live,new", got)
	}
}

func TestGameLabelAndTicketRedemption(t *testing.T) {
	ctx, s := context.Background(), open(t, filepath.Join(t.TempDir(), "pylon.db"))
	session := domain.GameSession{Player: "p", SlotID: "s", Build: domain.GameBuild{ProjectID: "prj", GameID: "g", Digest: "d"}}
	for _, newLabel := range []string{"first", "second"} {
		if label, err := s.GameLabel(ctx, session, newLabel); err != nil || label != "first" {
			t.Fatalf("GameLabel(%s) = %q, %v; want the first label", newLabel, label, err)
		}
	}
	other := session
	other.Player = "q"
	if label, err := s.GameLabel(ctx, other, "other"); err != nil || label != "other" {
		t.Fatalf("GameLabel of another player = %q, %v; want other", label, err)
	}

	now := time.Unix(1_800_000_000, 0)
	if err := s.AddGameTicket(ctx, domain.GameTicket{Hash: "t", Label: "first", ExpiresAt: now.Add(time.Minute)}, now); err != nil {
		t.Fatal(err)
	}
	if err := s.AddGameTicket(ctx, domain.GameTicket{Hash: "t", Label: "other", ExpiresAt: now.Add(time.Minute)}, now); err == nil {
		t.Fatal("AddGameTicket replaced a ticket with the same hash")
	}
	for _, tc := range []struct {
		name, hash, label string
		at                time.Time
		want              error
	}{
		{"unknown", "x", "first", now, domain.ErrTicketInvalid},
		{"wrong label", "t", "other", now, domain.ErrTicketInvalid},
		{"expired", "t", "first", now.Add(time.Minute), domain.ErrTicketInvalid},
		{"valid", "t", "first", now, nil},
		{"used", "t", "first", now, domain.ErrTicketInvalid},
	} {
		got, err := s.RedeemGameTicket(ctx, tc.hash, tc.label, tc.at)
		if !errors.Is(err, tc.want) {
			t.Fatalf("%s: RedeemGameTicket: %v, want %v", tc.name, err, tc.want)
		}
		if tc.want == nil && got != session {
			t.Fatalf("%s: RedeemGameTicket = %+v, want %+v", tc.name, got, session)
		}
	}
}
