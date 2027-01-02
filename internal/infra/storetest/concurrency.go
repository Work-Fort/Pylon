// SPDX-License-Identifier: Apache-2.0
package storetest

import (
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// testConcurrentWriters checks that writes happen one after the other, also
// those of several instances.
func testConcurrentWriters(t *testing.T, newDB New) {
	const writers = 8
	ctx, open := t.Context(), newDB(t)
	stores := []domain.Store{open(t), open(t)}
	// race runs f once for each writer at the same time, and returns how many
	// calls succeeded. The others must fail with want.
	race := func(what string, want error, f func(s domain.Store, i int) error) int {
		t.Helper()
		errs := make([]error, writers)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range writers {
			wg.Go(func() {
				<-start
				errs[i] = f(stores[i%len(stores)], i)
			})
		}
		close(start)
		wg.Wait()
		ok := 0
		for _, err := range errs {
			if err == nil {
				ok++
			} else if want == nil || !errors.Is(err, want) {
				t.Errorf("%s: %v, want %v", what, err, want)
			}
		}
		return ok
	}
	one := func(what string, want error, f func(s domain.Store, i int) error) {
		t.Helper()
		if n := race(what, want, f); n != 1 {
			t.Errorf("%s: %d succeeded, want 1", what, n)
		}
	}
	all := func(what string, f func(s domain.Store, i int) error) {
		t.Helper()
		if n := race(what, nil, f); n != writers {
			t.Errorf("%s: %d succeeded, want %d", what, n, writers)
		}
	}
	s, now := stores[0], time.Now()

	all("seed", func(s domain.Store, _ int) error { _, err := s.Seed(ctx, seed); return err })
	if list, err := s.ListServices(ctx); err != nil || len(list) != len(seed.Services) {
		t.Errorf("seeded services: %+v, %v", list, err)
	}
	one("create a service", domain.ErrConflict, func(s domain.Store, _ int) error {
		_, err := s.CreateService(ctx, domain.ServiceRecord{URL: "https://same.example.com"})
		return err
	})

	// Of the last super admins, one stays.
	ids := make([]string, writers)
	for i := range ids {
		g, err := s.CreateGrant(ctx, domain.Grant{PrincipalType: "user", Principal: fmt.Sprint(i), Role: "super_admin"})
		must(t, err)
		ids[i] = g.ID
	}
	if n := race("delete super admins", domain.ErrLastSuperAdmin, func(s domain.Store, i int) error { return s.DeleteGrant(ctx, ids[i], domain.RoleSuperAdmin, true) }); n != writers-1 {
		t.Errorf("deleted %d of %d super admins, want all but one", n, writers)
	}

	must(t, s.AddRouteTicket(ctx, domain.RouteTicket{Hash: "t", RouteID: "r", Host: "h", User: "u", ExpiresAt: now.Add(time.Hour)}, now))
	one("redeem a ticket", domain.ErrNotFound, func(s domain.Store, i int) error {
		return s.RedeemRouteTicket(ctx, "t", domain.RouteSession{Hash: fmt.Sprint(i), RouteID: "r", Host: "h", User: "u", ExpiresAt: now.Add(time.Hour), UsedAt: now}, "", now)
	})

	taken := errors.New("lock taken")
	one("lock a certificate", taken, func(s domain.Store, i int) error {
		_, ok, err := s.LockRouteCertificate(ctx, "h.test", fmt.Sprint(i), now, now.Add(time.Minute))
		if err == nil && !ok {
			return taken
		}
		return err
	})

	all("change certificate settings", func(s domain.Store, _ int) error {
		_, err := s.UpdateCertificateSettings(ctx, func(c *domain.CertificateSettings) error { c.PublicNamesPerWeek++; return nil })
		return err
	})
	if c, err := s.GetCertificateSettings(ctx); err != nil || c.PublicNamesPerWeek != 5+writers || c.Revision != 1+writers {
		t.Errorf("lost changes: %+v, %v", c, err)
	}

	all("create ceremony origins", func(s domain.Store, i int) error {
		_, err := s.CreateCeremonyOrigin(ctx, domain.CeremonyOrigin{ID: fmt.Sprint(i)})
		return err
	})
	origins, err := s.ListCeremonyOrigins(ctx)
	must(t, err)
	for _, o := range origins {
		if o.Revision < 1 || o.Revision > writers { // they are unique in the schema
			t.Errorf("revision %d of %s", o.Revision, o.ID)
		}
	}
	one("update a ceremony origin", domain.ErrStaleRevision, func(s domain.Store, _ int) error {
		_, err := s.UpdateCeremonyOrigin(ctx, domain.CeremonyOrigin{ID: origins[0].ID}, origins[0].Revision)
		return err
	})

	// Of several payloads with one revision, one is accepted.
	one("publish a notice", domain.ErrNoticeRevision, func(s domain.Store, i int) error {
		return s.PutMaintenanceNotice(ctx, published("a", "same", 1, fmt.Sprint(i), now), now)
	})
	all("publish the same notice", func(s domain.Store, _ int) error {
		return s.PutMaintenanceNotice(ctx, published("a", "retry", 1, "same", now), now)
	})
	must(t, s.PutMaintenanceNotice(ctx, revoked("a", "same", 2), now))
	must(t, s.PutMaintenanceNotice(ctx, revoked("a", "retry", 2), now))
	if n := race("publish many notices", domain.ErrTooManyNotices, func(s domain.Store, i int) error {
		for j := range 2 {
			if err := s.PutMaintenanceNotice(ctx, published("a", fmt.Sprint(i, j), 1, "x", now), now); err != nil {
				return err
			}
		}
		return nil
	}); n == writers {
		t.Error("no writer reached the limit")
	}
	if list, _, err := s.ListMaintenanceNotices(ctx, "", now); err != nil || len(list) != domain.MaxMaintenanceNotices {
		t.Errorf("%d active notices, %v; want the limit, %d", len(list), err, domain.MaxMaintenanceNotices)
	}

	const limit = 3
	n := 0
	var over *domain.PublicNameLimitError
	var mu sync.Mutex
	all("take public names", func(s domain.Store, i int) error {
		err := s.CreateRoute(ctx, domain.RouteRecord{ID: fmt.Sprint(i), ProjectID: "p", Body: []byte("{}"), CreatedAt: now},
			&domain.PublicNameTake{Host: fmt.Sprint(i), Limit: limit, Since: now.Add(-time.Hour), At: now})
		mu.Lock()
		defer mu.Unlock()
		if err == nil {
			n++
		} else if errors.As(err, &over) {
			err = nil
		}
		return err
	})
	if routes, err := s.ListRoutes(ctx); err != nil || n != limit || len(routes) != limit {
		t.Errorf("%d routes created, %d stored, %v; want the limit, %d", n, len(routes), err, limit)
	}
}
