// SPDX-License-Identifier: Apache-2.0
package sqlite_test

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/localauth"
)

var localAuth = domain.LocalAuth{
	Issuer: "issuer", Audience: "audience", ClientID: "client", KeyID: "key", SigningKeyPEM: "pem", ClientSecretHash: "hash-1",
	User: domain.LocalUser{Subject: "sub", Username: "user", DisplayName: "User"},
}

func commit() error { return nil }

func mustNotCommit(t *testing.T) func() error {
	return func() error {
		t.Error("beforeCommit was called")
		return nil
	}
}

// refreshRow is a stored refresh token.
type refreshRow struct {
	hash, family string
	used         bool
}

// refreshRows reads the stored tokens, ordered by hash, over a connection of
// its own, so it sees only what was committed.
func refreshRows(t *testing.T, path string) []refreshRow {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Query(`SELECT token_hash, family, used FROM local_refresh_tokens ORDER BY token_hash`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []refreshRow
	for rows.Next() {
		var r refreshRow
		if err := rows.Scan(&r.hash, &r.family, &r.used); err != nil {
			t.Fatal(err)
		}
		got = append(got, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return got
}

func wantRefreshRows(t *testing.T, path string, want ...refreshRow) {
	t.Helper()
	if got := refreshRows(t, path); !slices.Equal(got, want) {
		t.Fatalf("stored refresh tokens = %+v, want %+v", got, want)
	}
}

// token returns a refresh token that expires after ttl, which may be negative.
func token(hash, family string, ttl time.Duration) domain.LocalRefreshToken {
	return domain.LocalRefreshToken{Hash: hash, Family: family, ExpiresAt: time.Now().Add(ttl)}
}

func addTokens(t *testing.T, s domain.Store, tokens ...domain.LocalRefreshToken) {
	t.Helper()
	for _, tok := range tokens {
		if err := s.AddRefreshToken(context.Background(), tok); err != nil {
			t.Fatalf("AddRefreshToken(%s): %v", tok.Hash, err)
		}
	}
}

func TestInitLocalOnce(t *testing.T) {
	ctx, path := context.Background(), filepath.Join(t.TempDir(), "pylon.db")
	s := open(t, path)
	if _, err := s.GetLocalAuth(ctx); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("GetLocalAuth before InitLocal: %v, want ErrNotFound", err)
	}

	calls := 0
	created, err := s.InitLocal(ctx, seed, localAuth, nil, func() error { calls++; return nil })
	if err != nil || !created || calls != 1 {
		t.Fatalf("InitLocal = %v, %v with %d beforeCommit calls; want true and one call", created, err, calls)
	}
	s.Close()

	s = open(t, path)
	other := localAuth
	other.Issuer, other.ClientSecretHash, other.User.Username = "other", "other", "other"
	if created, err := s.InitLocal(ctx, domain.Seed{}, other, nil, mustNotCommit(t)); err != nil || created {
		t.Fatalf("second InitLocal = %v, %v; want false", created, err)
	}
	if got, err := s.GetLocalAuth(ctx); err != nil || got != localAuth {
		t.Errorf("GetLocalAuth = %+v, %v; want the first content", got, err)
	}
	if services, err := s.ListServices(ctx); err != nil || len(services) != len(seed.Services) {
		t.Errorf("ListServices = %+v, %v; want the seeded services", services, err)
	}
}

func TestInitLocalRollsBack(t *testing.T) {
	ctx := context.Background()
	s := open(t, filepath.Join(t.TempDir(), "pylon.db"))
	fail := errors.New("beforeCommit failed")
	if created, err := s.InitLocal(ctx, seed, localAuth, nil, func() error { return fail }); !errors.Is(err, fail) || created {
		t.Fatalf("InitLocal = %v, %v; want the beforeCommit error", created, err)
	}
	if _, err := s.GetLocalAuth(ctx); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("GetLocalAuth after a rollback: %v, want ErrNotFound", err)
	}
	if created, err := s.InitLocal(ctx, seed, localAuth, nil, commit); err != nil || !created {
		t.Errorf("InitLocal after a rollback = %v, %v; want true", created, err)
	}
}

func TestInitLocalRefusesSeededStore(t *testing.T) {
	ctx := context.Background()
	s := open(t, filepath.Join(t.TempDir(), "pylon.db"))
	if _, err := s.Seed(ctx, seed); err != nil {
		t.Fatal(err)
	}
	if created, err := s.InitLocal(ctx, seed, localAuth, nil, mustNotCommit(t)); !errors.Is(err, domain.ErrNotLocal) || created {
		t.Fatalf("InitLocal = %v, %v; want ErrNotLocal", created, err)
	}
}

func TestClientSecretHash(t *testing.T) {
	ctx, path := context.Background(), filepath.Join(t.TempDir(), "pylon.db")
	s := open(t, path)
	if _, err := s.ClientSecretHash(ctx); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("ClientSecretHash before InitLocal: %v, want ErrNotFound", err)
	}
	if err := s.ResetClientSecret(ctx, "hash", mustNotCommit(t)); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("ResetClientSecret before InitLocal: %v, want ErrNotFound", err)
	}

	auth := localAuth
	firstSecret, firstHash := localauth.NewClientSecret()
	auth.ClientSecretHash = firstHash
	if _, err := s.InitLocal(ctx, seed, auth, nil, commit); err != nil {
		t.Fatal(err)
	}
	wantHash := func(want string, secrets ...string) {
		t.Helper()
		got, err := s.ClientSecretHash(ctx)
		if err != nil || got != want {
			t.Fatalf("ClientSecretHash = %q, %v; want %q", got, err, want)
		}
		if slices.Contains(secrets, got) {
			t.Fatal("ClientSecretHash returned a plain secret")
		}
	}
	wantHash(firstHash, firstSecret)
	addTokens(t, s, token("a", "f", time.Hour))

	secondSecret, secondHash := localauth.NewClientSecret()
	if secondHash == firstHash {
		t.Fatal("two client secrets have the same hash")
	}
	fail := errors.New("beforeCommit failed")
	if err := s.ResetClientSecret(ctx, secondHash, func() error { return fail }); !errors.Is(err, fail) {
		t.Fatalf("ResetClientSecret: %v, want the beforeCommit error", err)
	}
	wantHash(firstHash, firstSecret, secondSecret)
	wantRefreshRows(t, path, refreshRow{"a", "f", false})

	if err := s.ResetClientSecret(ctx, secondHash, commit); err != nil {
		t.Fatal(err)
	}
	wantHash(secondHash, firstSecret, secondSecret)
	wantRefreshRows(t, path)
}

func TestRotateRefreshTokenKeepsFamily(t *testing.T) {
	ctx, path := context.Background(), filepath.Join(t.TempDir(), "pylon.db")
	s := open(t, path)
	addTokens(t, s, token("a1", "a", time.Hour))

	if err := s.RotateRefreshToken(ctx, "a1", token("a2", "ignored", time.Hour)); err != nil {
		t.Fatal(err)
	}
	wantRefreshRows(t, path, refreshRow{"a1", "a", true}, refreshRow{"a2", "a", false})

	if err := s.RotateRefreshToken(ctx, "a2", token("a3", "", time.Hour)); err != nil {
		t.Fatal(err)
	}
	wantRefreshRows(t, path, refreshRow{"a1", "a", true}, refreshRow{"a2", "a", true}, refreshRow{"a3", "a", false})
}

func TestRotateRefreshTokenReuseDeletesFamily(t *testing.T) {
	ctx, path := context.Background(), filepath.Join(t.TempDir(), "pylon.db")
	s := open(t, path)
	addTokens(t, s, token("a1", "a", time.Hour), token("b1", "b", time.Hour))
	if err := s.RotateRefreshToken(ctx, "a1", token("a2", "", time.Hour)); err != nil {
		t.Fatal(err)
	}

	if err := s.RotateRefreshToken(ctx, "a1", token("a3", "", time.Hour)); !errors.Is(err, domain.ErrTokenReused) {
		t.Fatalf("reusing a token: %v, want ErrTokenReused", err)
	}
	// Read over another connection, so the deletion was committed.
	wantRefreshRows(t, path, refreshRow{"b1", "b", false})

	s.Close()
	s = open(t, path)
	if err := s.RotateRefreshToken(ctx, "a2", token("a4", "", time.Hour)); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("rotating the successor of a reused token: %v, want ErrNotFound", err)
	}
	wantRefreshRows(t, path, refreshRow{"b1", "b", false})
}

func TestRotateRefreshTokenUnknownOrExpired(t *testing.T) {
	ctx, path := context.Background(), filepath.Join(t.TempDir(), "pylon.db")
	s := open(t, path)
	addTokens(t, s, token("live", "a", time.Hour), token("expired", "b", -time.Hour))

	for _, hash := range []string{"unknown", "expired"} {
		if err := s.RotateRefreshToken(ctx, hash, token("next", "", time.Hour)); !errors.Is(err, domain.ErrNotFound) {
			t.Errorf("RotateRefreshToken(%s): %v, want ErrNotFound", hash, err)
		}
	}
	wantRefreshRows(t, path, refreshRow{"expired", "b", false}, refreshRow{"live", "a", false})

	addTokens(t, s, token("new", "c", time.Hour))
	wantRefreshRows(t, path, refreshRow{"live", "a", false}, refreshRow{"new", "c", false})
}

func TestDeleteRefreshFamily(t *testing.T) {
	ctx, path := context.Background(), filepath.Join(t.TempDir(), "pylon.db")
	s := open(t, path)
	addTokens(t, s, token("a1", "a", time.Hour), token("a2", "a", time.Hour), token("b1", "b", time.Hour))

	if err := s.DeleteRefreshFamily(ctx, "a"); err != nil {
		t.Fatal(err)
	}
	wantRefreshRows(t, path, refreshRow{"b1", "b", false})
}

func TestRotateRefreshTokenRollsBack(t *testing.T) {
	ctx, path := context.Background(), filepath.Join(t.TempDir(), "pylon.db")
	s := open(t, path)
	addTokens(t, s, token("a1", "a", time.Hour), token("b1", "b", time.Hour))

	// The successor's hash is taken, so storing it fails after a1 was marked.
	err := s.RotateRefreshToken(ctx, "a1", token("b1", "", time.Hour))
	if err == nil || errors.Is(err, domain.ErrTokenReused) || errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("rotating to a taken hash: %v, want a storage error", err)
	}
	wantRefreshRows(t, path, refreshRow{"a1", "a", false}, refreshRow{"b1", "b", false})
}
