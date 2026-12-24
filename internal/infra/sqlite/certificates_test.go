// SPDX-License-Identifier: Apache-2.0
package sqlite_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/sqlite"
)

func TestRouteCertificateLock(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "p.db")
	// Two instances with their own connections.
	var stores [2]domain.Store
	for i := range stores {
		s, err := sqlite.Open(ctx, path)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		stores[i] = s
	}
	a, b := stores[0], stores[1]
	now := time.Now()
	lock := func(s domain.Store, holder string, at time.Time) bool {
		t.Helper()
		_, ok, err := s.LockRouteCertificate(ctx, "h.test", holder, at, at.Add(time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !lock(a, "a", now) || lock(b, "b", now) {
		t.Fatal("want the lock for a only")
	}
	if err := a.SetCertificateChallenge(ctx, "h.test", "a", []byte("digest")); err != nil {
		t.Fatal(err)
	}
	if d, err := b.GetCertificateChallenge(ctx, "h.test", now); err != nil || string(d) != "digest" {
		t.Errorf("the other instance sees challenge %q, %v", d, err)
	}

	// An instance that died loses the lock, and can't write any more.
	later := now.Add(2 * time.Minute)
	if !lock(b, "b", later) {
		t.Fatal("expired lock not taken over")
	}
	if _, err := b.GetCertificateChallenge(ctx, "h.test", later); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("challenge of the old order: %v", err)
	}
	c := domain.RouteCertificate{Host: "h.test", Source: "internal", Chain: "chain", SealedKey: []byte{1}, NotBefore: now, NotAfter: later}
	if err := a.FinishRouteCertificate(ctx, c, "a"); !errors.Is(err, domain.ErrConflict) {
		t.Errorf("finish without the lock: %v", err)
	}
	if err := b.FinishRouteCertificate(ctx, c, "b"); err != nil {
		t.Fatal(err)
	}
	if list, err := a.ListRouteCertificates(ctx); err != nil || len(list) != 1 || list[0].Chain != "chain" || !list[0].NotAfter.Equal(later.Truncate(time.Millisecond)) {
		t.Errorf("stored %+v, %v", list, err)
	}
	if !lock(a, "a", later) {
		t.Error("finished order kept the lock")
	}
}

func TestTakePublicName(t *testing.T) {
	ctx := context.Background()
	s, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	const week = 7 * 24 * time.Hour
	start := time.Now().Truncate(time.Millisecond)
	taking := func(host string, at time.Time) *domain.PublicNameTake {
		return &domain.PublicNameTake{Host: host, Limit: 1, Since: at.Add(-week), At: at}
	}
	route := func(id, project, body string) domain.RouteRecord {
		return domain.RouteRecord{ID: id, ProjectID: project, Body: []byte(body), CreatedAt: start}
	}
	refused := func(err error) {
		t.Helper()
		var over *domain.PublicNameLimitError
		if !errors.As(err, &over) || !over.Oldest.Equal(start) {
			t.Fatalf("over the limit: %v", err)
		}
	}
	// A route that isn't stored takes no name.
	if err := s.UpdateRoute(ctx, route("none", "p", "{}"), taking("lost.test", start)); !errors.Is(err, domain.ErrNotFound) {
		t.Fatal(err)
	}
	if err := s.CreateRoute(ctx, route("r1", "p", "{}"), taking("a.test", start)); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateRoute(ctx, route("r1", "q", "{}"), taking("lost.test", start)); !errors.Is(err, domain.ErrConflict) {
		t.Fatal(err)
	}
	if err := s.CreateRoute(ctx, route("r2", "q", "{}"), taking("b.test", start)); err != nil {
		t.Fatal(err)
	}

	// And a name over the limit stores no route.
	hour := start.Add(time.Hour)
	refused(s.CreateRoute(ctx, route("r3", "p", "{}"), taking("b.test", hour)))
	if _, err := s.GetRoute(ctx, "r3"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("refused route: %v", err)
	}
	refused(s.UpdateRoute(ctx, route("r1", "p", `{"x":1}`), taking("b.test", hour)))
	if r, err := s.GetRoute(ctx, "r1"); err != nil || string(r.Body) != "{}" {
		t.Errorf("refused update stored %s, %v", r.Body, err)
	}

	if err := s.UpdateRoute(ctx, route("r1", "p", "{}"), taking("a.test", hour)); err != nil {
		t.Errorf("known name: %v", err)
	}
	if err := s.UpdateRoute(ctx, route("r1", "p", "{}"), taking("b.test", start.Add(week+time.Second))); err != nil {
		t.Errorf("a week later: %v", err)
	}
}
