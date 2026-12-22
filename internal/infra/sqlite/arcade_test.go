// SPDX-License-Identifier: Apache-2.0
package sqlite_test

import (
	"context"
	"database/sql"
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
