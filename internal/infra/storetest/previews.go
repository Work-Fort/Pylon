// SPDX-License-Identifier: Apache-2.0
package storetest

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Work-Fort/Pylon/internal/domain"
)

func testPreviews(t *testing.T, newDB New) {
	ctx, open := t.Context(), newDB(t)
	s := open(t)
	now := time.UnixMilli(time.Now().UnixMilli())
	gone := func(what string, err error) {
		t.Helper()
		if !errors.Is(err, domain.ErrNotFound) {
			t.Errorf("%s: %v, want not found", what, err)
		}
	}

	vm := domain.PreviewTarget{Ref: "a", VMID: "vm", EndpointName: "web", CreatedAt: now.UTC()}
	local := domain.PreviewTarget{Ref: "b", EndpointID: "ep", CreatedAt: now.UTC()}
	must(t, s.CreatePreviewTarget(ctx, vm))
	must(t, s.CreatePreviewTarget(ctx, local))
	if got, err := open(t).GetPreviewTarget(ctx, "a"); err != nil || got != vm {
		t.Fatalf("target = %+v, %v", got, err)
	}
	_, err := s.GetPreviewTarget(ctx, "c")
	gone("unknown target", err)

	web := domain.PreviewSession{
		ID: "1", Ref: "a", Issuer: "iss", Subject: "sub", Host: "1.apps", ParentOrigin: "https://fort",
		TicketHash: "t1", TicketExpiresAt: now.Add(time.Minute), ExpiresAt: now.Add(time.Hour),
	}
	relay := domain.PreviewSession{ID: "2", Ref: "b", Issuer: "iss", Subject: "sub", ExpiresAt: now.Add(time.Hour)}
	must(t, s.CreatePreviewSession(ctx, web, now))
	must(t, s.CreatePreviewSession(ctx, relay, now))
	gone("session of an unknown target", s.CreatePreviewSession(ctx, domain.PreviewSession{ID: "3", Ref: "c", ExpiresAt: now.Add(time.Hour)}, now))
	if got, target, err := s.GetPreviewSession(ctx, "1", now); err != nil || got != web || target != vm {
		t.Fatalf("session = %+v, %+v, %v", got, target, err)
	}
	if got, target, err := s.GetPreviewSession(ctx, "2", now); err != nil || got != relay || target != local {
		t.Fatalf("session = %+v, %+v, %v", got, target, err)
	}
	_, _, err = s.GetPreviewSession(ctx, "1", now.Add(time.Hour))
	gone("expired session", err)

	gone("ticket of another session", s.RedeemPreviewTicket(ctx, "2", "", "t1", "c", now))
	gone("no ticket", s.RedeemPreviewTicket(ctx, "2", "", "", "c", now))
	gone("ticket on another host", s.RedeemPreviewTicket(ctx, "1", "2.apps", "t1", "c", now))
	gone("expired ticket", s.RedeemPreviewTicket(ctx, "1", "1.apps", "t1", "c", now.Add(time.Minute)))
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if err := s.RedeemPreviewTicket(ctx, "1", "1.apps", "t1", "c1", now); err == nil {
				wins.Add(1)
			} else if !errors.Is(err, domain.ErrNotFound) {
				t.Errorf("redeem: %v", err)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Errorf("a ticket worked %d times", wins.Load())
	}
	if got, _, err := s.GetPreviewSession(ctx, "1", now); err != nil || got.CookieHash != "c1" || got.TicketHash != "" {
		t.Errorf("after redeeming: %+v, %v", got, err)
	}

	must(t, s.DeletePreviewSession(ctx, "2"))
	gone("deleted twice", s.DeletePreviewSession(ctx, "2"))
	if ids, err := s.DeletePreviewTarget(ctx, "a"); err != nil || len(ids) != 1 || ids[0] != "1" {
		t.Errorf("deleted sessions %v, %v", ids, err)
	}
	_, _, err = s.GetPreviewSession(ctx, "1", now)
	gone("session of a deleted target", err)
	_, err = s.DeletePreviewTarget(ctx, "a")
	gone("target deleted twice", err)

	must(t, s.CreatePreviewSession(ctx, relay, now))
	relay.ID, relay.ExpiresAt = "4", now.Add(3*time.Hour)
	must(t, s.CreatePreviewSession(ctx, relay, now.Add(2*time.Hour)))
	_, _, err = s.GetPreviewSession(ctx, "2", now)
	gone("expired session after the next one", err)
}
