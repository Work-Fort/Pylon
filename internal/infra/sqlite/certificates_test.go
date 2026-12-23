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
	take := func(project, host string, at time.Time, want bool) time.Time {
		t.Helper()
		oldest, ok, err := s.TakePublicName(ctx, project, host, 1, at.Add(-week), at)
		if err != nil || ok != want {
			t.Fatalf("%s takes %s: %v, %v", project, host, ok, err)
		}
		return oldest
	}
	take("p", "a.test", start, true)
	if oldest := take("p", "b.test", start.Add(time.Hour), false); !oldest.Equal(start) {
		t.Errorf("oldest %v, want %v", oldest, start)
	}
	take("p", "a.test", start.Add(time.Hour), true) // not new
	take("q", "b.test", start, true)
	take("p", "b.test", start.Add(week+time.Second), true)
}
