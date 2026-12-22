// SPDX-License-Identifier: Apache-2.0
package arcade_test

import (
	"context"
	"errors"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Work-Fort/Pylon/internal/arcade"
	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/sqlite"
)

const gamesDomain = "games.example"

// fakeAccess answers every check with err.
type fakeAccess struct{ err error }

func (f *fakeAccess) CheckGame(context.Context, string, domain.GameBuild) (domain.GameInfo, error) {
	return domain.GameInfo{}, f.err
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func openStore(t *testing.T, path string) domain.Store {
	t.Helper()
	store, err := sqlite.Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	return store
}

func newLauncher(t *testing.T, store domain.GameStore, access domain.GameAccess, c *clock) *arcade.Launcher {
	t.Helper()
	l, err := arcade.New(gamesDomain, store, access, c.now)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func fixture(t *testing.T) (*arcade.Launcher, *fakeAccess, *clock) {
	t.Helper()
	access, c := &fakeAccess{}, &clock{time.Unix(1_800_000_000, 0)}
	return newLauncher(t, openStore(t, filepath.Join(t.TempDir(), "p.db")), access, c), access, c
}

func session(player string) domain.GameSession {
	return domain.GameSession{
		Player: player,
		Build:  domain.GameBuild{ProjectID: "prj", GameID: "game", Digest: strings.Repeat("a", 64)},
		SlotID: "slot",
	}
}

// launch returns the host and the ticket of a new launch.
func launch(t *testing.T, l *arcade.Launcher, s domain.GameSession) (host, ticket string) {
	t.Helper()
	got, err := l.Launch(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(got.URL)
	if err != nil {
		t.Fatal("launch URL is not a URL")
	}
	if u.Scheme != "https" || u.Path != "/" || u.RawQuery != "" || u.User != nil || u.Fragment == "" {
		t.Fatal("launch URL must be https://<host>/#<ticket>")
	}
	return u.Host, u.Fragment
}

func TestNewNeedsAccessCheck(t *testing.T) {
	if _, err := arcade.New(gamesDomain, nil, nil, nil); err == nil {
		t.Fatal("a launcher without an access check was created")
	}
}

func TestRedeemOnce(t *testing.T) {
	l, _, _ := fixture(t)
	ctx := context.Background()
	host, ticket := launch(t, l, session("alice"))

	if !regexp.MustCompile(`^[a-z2-7]{32}\.games\.example$`).MatchString(host) {
		t.Fatalf("host = %q", host)
	}
	got, err := l.Redeem(ctx, host, ticket)
	if err != nil || got != session("alice") {
		t.Fatalf("redeem = %+v, %v", got, err)
	}
	if _, err := l.Redeem(ctx, host, ticket); !errors.Is(err, domain.ErrTicketInvalid) {
		t.Fatalf("replay = %v, want ErrTicketInvalid", err)
	}
}

func TestRedeemOnlyOnItsHost(t *testing.T) {
	l, _, _ := fixture(t)
	ctx := context.Background()
	host, ticket := launch(t, l, session("alice"))
	other, _ := launch(t, l, session("bob"))
	label := strings.TrimSuffix(host, "."+gamesDomain)

	for _, h := range []string{other, label, label + ".evilgames.example", gamesDomain, ""} {
		if _, err := l.Redeem(ctx, h, ticket); !errors.Is(err, domain.ErrTicketInvalid) {
			t.Errorf("redeem on %q = %v, want ErrTicketInvalid", h, err)
		}
	}
	if _, err := l.Redeem(ctx, host, "unknown"); !errors.Is(err, domain.ErrTicketInvalid) {
		t.Errorf("unknown ticket = %v, want ErrTicketInvalid", err)
	}
	if _, err := l.Redeem(ctx, host, ticket); err != nil {
		t.Errorf("redeem on its own host = %v", err)
	}
}

func TestTicketExpires(t *testing.T) {
	l, _, c := fixture(t)
	ctx := context.Background()

	host, ticket := launch(t, l, session("alice"))
	c.t = c.t.Add(60*time.Second - time.Millisecond)
	if _, err := l.Redeem(ctx, host, ticket); err != nil {
		t.Fatalf("just before expiry: %v", err)
	}
	host, ticket = launch(t, l, session("alice"))
	c.t = c.t.Add(60 * time.Second)
	if _, err := l.Redeem(ctx, host, ticket); !errors.Is(err, domain.ErrTicketInvalid) {
		t.Fatalf("after 60 seconds = %v, want ErrTicketInvalid", err)
	}
}

// Two Pylon stores on one database, so that SQLite itself and not the single
// connection of a store has to decide.
func TestSimultaneousRedeem(t *testing.T) {
	path := filepath.Join(t.TempDir(), "p.db")
	c := &clock{time.Unix(1_800_000_000, 0)}
	launchers := []*arcade.Launcher{
		newLauncher(t, openStore(t, path), &fakeAccess{}, c),
		newLauncher(t, openStore(t, path), &fakeAccess{}, c),
	}
	for range 5 {
		host, ticket := launch(t, launchers[0], session("alice"))
		start, errs := make(chan struct{}), make(chan error, 16)
		var wg sync.WaitGroup
		for i := range cap(errs) {
			wg.Go(func() {
				<-start
				_, err := launchers[i%2].Redeem(context.Background(), host, ticket)
				errs <- err
			})
		}
		close(start)
		wg.Wait()
		close(errs)
		won := 0
		for err := range errs {
			if err == nil {
				won++
			} else if !errors.Is(err, domain.ErrTicketInvalid) {
				t.Errorf("redeem = %v", err)
			}
		}
		if won != 1 {
			t.Fatalf("%d of the simultaneous attempts succeeded, want 1", won)
		}
	}
}

func TestAddresses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "p.db")
	c := &clock{time.Unix(1_800_000_000, 0)}
	base := session("alice")
	first, _ := launch(t, newLauncher(t, openStore(t, path), &fakeAccess{}, c), base)

	// A second store on the same file stands for a restart.
	l := newLauncher(t, openStore(t, path), &fakeAccess{}, c)
	if again, _ := launch(t, l, base); again != first {
		t.Errorf("reopening gave %q, then %q", first, again)
	}
	seen := map[string]string{first: "alice"}
	for name, change := range map[string]func(*domain.GameSession){
		"player":  func(s *domain.GameSession) { s.Player = "bob" },
		"project": func(s *domain.GameSession) { s.Build.ProjectID = "other" },
		"game":    func(s *domain.GameSession) { s.Build.GameID = "other" },
		"digest":  func(s *domain.GameSession) { s.Build.Digest = strings.Repeat("b", 64) },
		"slot":    func(s *domain.GameSession) { s.SlotID = "other" },
	} {
		s := base
		change(&s)
		host, ticket := launch(t, l, s)
		if with, dup := seen[host]; dup {
			t.Errorf("another %s shares its address with %s", name, with)
		}
		seen[host] = name
		if got, err := l.Redeem(context.Background(), host, ticket); err != nil || got != s {
			t.Errorf("another %s: redeem = %+v, %v", name, got, err)
		}
	}
}

func TestNoTicketWithoutAccess(t *testing.T) {
	l, access, _ := fixture(t)
	for _, want := range []error{domain.ErrNoGameAccess, domain.ErrBuildNotAvailable, domain.ErrUnreachable, errors.New("other")} {
		access.err = want
		if got, err := l.Launch(context.Background(), session("alice")); !errors.Is(err, want) || got != (arcade.Launch{}) {
			t.Errorf("launch = %v, want %v and no launch", err, want)
		}
	}
}

func TestRateLimitPerPlayer(t *testing.T) {
	l, _, c := fixture(t)
	ctx := context.Background()
	for range 10 {
		launch(t, l, session("alice"))
	}
	if _, err := l.Launch(ctx, session("alice")); !errors.Is(err, arcade.ErrRateLimited) {
		t.Fatalf("launch 11 = %v, want ErrRateLimited", err)
	}
	launch(t, l, session("bob"))
	c.t = c.t.Add(time.Minute)
	launch(t, l, session("alice"))
}
