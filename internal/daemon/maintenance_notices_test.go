// SPDX-License-Identifier: Apache-2.0
package daemon_test

import (
	"fmt"
	"math"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/Work-Fort/Proto/wire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/Work-Fort/Pylon/internal/daemon"
	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/maintenance"
	"github.com/Work-Fort/Pylon/internal/noticetest"
)

const (
	noticesPath = "/api/maintenance-notices"
	putNotice   = "/api/admin/maintenance-notices/"
)

type noticePylon struct{ iconPylon }

// startNoticePylon starts a Pylon with the ID noticetest.FortID that trusts keys.
func startNoticePylon(t *testing.T, path, fortID string, signers ...noticetest.Signer) noticePylon {
	t.Helper()
	return startPinnedPylon(t, path, fortID, nil, signers...)
}

// startPinnedPylon is startNoticePylon with senders from the startup configuration.
func startPinnedPylon(t *testing.T, path, fortID string, senders []domain.PrincipalRef, signers ...noticetest.Signer) noticePylon {
	t.Helper()
	var keys []domain.MaintenanceNoticeKey
	for _, s := range signers {
		keys = append(keys, s.MaintenanceNoticeKey)
	}
	v, err := maintenance.New(fortID, keys)
	if err != nil {
		t.Fatal(err)
	}
	return noticePylon{startIconPylon(t, path, func(a *daemon.Admin) { a.MaintenanceNotices, a.NoticeSenders = v, senders })}
}

// put sends p as an operator, signed by s.
func (p noticePylon) put(t *testing.T, s noticetest.Signer, payload *pylonv1.MaintenanceNoticePayload, want int) *pylonv1.PutMaintenanceNoticeResponse {
	t.Helper()
	body := p.expect(t, "op", "PUT", putNotice+payload.GetNoticeId(), []byte(s.Body(t, payload)), want)
	var out pylonv1.PutMaintenanceNoticeResponse
	if want == http.StatusOK {
		if err := strictProtoJSON.Unmarshal(body, &out); err != nil {
			t.Fatalf("not a PutMaintenanceNoticeResponse: %v\n%s", err, body)
		}
	}
	return &out
}

func (p noticePylon) dismiss(t *testing.T, caller, id, issuer string, revision uint64, want int) {
	t.Helper()
	p.expect(t, caller, "POST", noticesPath+"/"+id+"/dismiss", fmt.Appendf(nil, `{"issuer":%q,"revision":"%d"}`, issuer, revision), want)
}

// sees checks which notices, as id@revision, the caller gets from both endpoints,
// and that the public discovery has none.
func (p noticePylon) sees(t *testing.T, caller string, want ...string) []*pylonv1.MaintenanceNotice {
	t.Helper()
	rr := p.send(t, caller, "GET", noticesPath, nil)
	var list pylonv1.ListMaintenanceNoticesResponse
	if err := strictProtoJSON.Unmarshal(rr.Body.Bytes(), &list); err != nil || rr.Code != http.StatusOK || rr.Header().Get("Cache-Control") != "private, no-cache" {
		t.Fatalf("list as %s: %d %v %s (error %v)", caller, rr.Code, rr.Header(), rr.Body, err)
	}
	var services pylonv1.ServiceList
	if err := strictProtoJSON.Unmarshal(p.expect(t, caller, "GET", "/api/services", nil, http.StatusOK), &services); err != nil {
		t.Fatal(err)
	}
	if !slices.EqualFunc(list.Notices, services.MaintenanceNotices, func(a, b *pylonv1.MaintenanceNotice) bool { return proto.Equal(a, b) }) {
		t.Errorf("%s: listed %v, but the service list has %v", caller, list.Notices, services.MaintenanceNotices)
	}
	var got []string
	for _, n := range list.Notices {
		got = append(got, fmt.Sprint(n.Id, "@", n.Revision))
	}
	if !slices.Equal(got, want) {
		t.Errorf("%s sees %v, want %v", caller, got, want)
	}
	if public := string(p.expect(t, "", "GET", "/api/discovery", nil, http.StatusOK)); strings.Contains(public, "notice") || strings.Contains(public, "Planned") {
		t.Errorf("discovery has notices: %s", public)
	}
	return list.Notices
}

func TestMaintenanceNoticeIsolation(t *testing.T) {
	const ops = "example-operations"
	path := func(t *testing.T) string { return filepath.Join(t.TempDir(), "pylon.db") }

	t.Run("publish, read, expire and revoke", func(t *testing.T) {
		t.Parallel()
		s := noticetest.NewSigner(t, "k1", ops)
		p := startNoticePylon(t, path(t), noticetest.FortID, s)
		for _, caller := range []string{"user", "op", worker} {
			p.sees(t, caller)
		}
		in := noticetest.Publish("rollout", 3) // starts in half an hour
		out := p.put(t, s, in, http.StatusOK)
		want := &pylonv1.MaintenanceNotice{Id: "rollout", Issuer: ops, Revision: 3, Kind: in.Kind, Severity: in.Severity, Title: in.Title,
			Body: in.Body, StartsAt: in.StartsAt, EndsAt: in.EndsAt, PublishedAt: in.PublishedAt, ExpiresAt: in.ExpiresAt}
		if out.Id != "rollout" || out.Issuer != ops || out.Revision != 3 || out.Revoked || !proto.Equal(out.Notice, want) {
			t.Errorf("PUT answered %v, want the notice %v", out, want)
		}
		for _, caller := range []string{"user", "op", worker} {
			if got := p.sees(t, caller, "rollout@3"); len(got) != 1 || !proto.Equal(got[0], want) {
				t.Errorf("%s got %v, want %v", caller, got, want)
			}
		}
		p.expect(t, "", "GET", noticesPath, nil, http.StatusUnauthorized)
		p.expect(t, "", "PUT", putNotice+"rollout", []byte(s.Body(t, in)), http.StatusUnauthorized)

		if out := p.put(t, s, noticetest.Revoke("rollout", 4), http.StatusOK); !out.Revoked || out.Notice != nil || out.Revision != 4 {
			t.Errorf("revocation answered %v", out)
		}
		p.sees(t, "user")

		short := noticetest.Publish("short", 1)
		short.ExpiresAt = timestamppb.New(time.Now().Add(3 * time.Second))
		p.put(t, s, short, http.StatusOK)
		p.sees(t, "user", "short@1")
		p.dismiss(t, "op", "short", ops, 1, http.StatusNoContent)
		time.Sleep(time.Until(short.ExpiresAt.AsTime()))
		p.dismiss(t, "user", "short", ops, 1, http.StatusNotFound)
		p.sees(t, "user")
		// Reading pruned it: an earlier time has nothing either, for nobody.
		for _, reader := range []string{"oidc:https%3A%2F%2Fid.example:1", "oidc:https%3A%2F%2Fid.example:2"} {
			if list, expired, err := p.store.ListMaintenanceNotices(t.Context(), reader, time.Now().Add(-time.Hour)); err != nil || expired || len(list) != 0 {
				t.Errorf("still stored for %s: %v, %v, %v", reader, list, expired, err)
			}
		}
		// There is no other way to remove one.
		for _, caller := range []string{"op", "super"} {
			p.expect(t, caller, "DELETE", putNotice+"rollout", nil, http.StatusMethodNotAllowed)
		}
	})

	t.Run("no replay after a restart and a key rotation", func(t *testing.T) {
		t.Parallel()
		db, before, after := path(t), noticetest.NewSigner(t, "k1", ops), noticetest.NewSigner(t, "k2", ops)
		old := noticetest.Publish("rollout", 5) // signed, but it arrives last
		oldBody := []byte(before.Body(t, old))
		revocation := noticetest.Revoke("rollout", 6)
		revocation.ExpiresAt = timestamppb.New(time.Now().Add(time.Millisecond))

		p := startNoticePylon(t, db, noticetest.FortID, before)
		p.put(t, before, revocation, http.StatusOK)
		p.expect(t, "op", "PUT", putNotice+"rollout", oldBody, http.StatusConflict)

		p = startNoticePylon(t, db, noticetest.FortID, before, after)
		p.expect(t, "op", "PUT", putNotice+"rollout", oldBody, http.StatusConflict)
		p.put(t, after, noticetest.Publish("rollout", 5), http.StatusConflict)
		p.put(t, after, noticetest.Publish("rollout", 6), http.StatusConflict)
		p.sees(t, "user")
		p.put(t, after, noticetest.Publish("rollout", 7), http.StatusOK)
		p.sees(t, "user", "rollout@7")

		p = startNoticePylon(t, db, noticetest.FortID, after) // the old key is gone
		p.expect(t, "op", "PUT", putNotice+"rollout", oldBody, http.StatusForbidden)
		p.sees(t, "user", "rollout@7")
	})

	t.Run("one payload for a revision", func(t *testing.T) {
		t.Parallel()
		s := noticetest.NewSigner(t, "k1", ops)
		p := startNoticePylon(t, path(t), noticetest.FortID, s)
		const writers = 6
		codes, bodies := make([]int, writers), make([][]byte, writers)
		var wg sync.WaitGroup
		for i := range writers {
			in := noticetest.Publish("rollout", 1)
			in.Title = fmt.Sprint("Title ", i)
			bodies[i] = []byte(s.Body(t, in))
			wg.Go(func() { codes[i] = p.send(t, "op", "PUT", putNotice+"rollout", bodies[i]).Code })
		}
		wg.Wait()
		winner := slices.Index(codes, http.StatusOK)
		sorted := slices.Sorted(slices.Values(codes))
		if sorted[0] != http.StatusOK || sorted[1] != http.StatusConflict || sorted[writers-1] != http.StatusConflict {
			t.Fatalf("answers %v, want one 200 and the rest 409", codes)
		}
		p.expect(t, "op", "PUT", putNotice+"rollout", bodies[winner], http.StatusOK)
		if got := p.sees(t, "user", "rollout@1"); len(got) != 1 || got[0].Title != fmt.Sprint("Title ", winner) {
			t.Errorf("stored %v, want that of writer %d", got, winner)
		}
	})

	t.Run("nothing without keys or a fort ID", func(t *testing.T) {
		t.Parallel()
		s := noticetest.NewSigner(t, "k1", ops)
		s.AllowWildcard = true
		for name, tc := range map[string]struct {
			p    noticePylon
			want int
		}{
			"no keys":    {startNoticePylon(t, path(t), noticetest.FortID), http.StatusNotFound},
			"no fort ID": {startNoticePylon(t, path(t), "", s), http.StatusServiceUnavailable},
		} {
			for _, caller := range []string{"op", "super"} {
				for _, fort := range []string{noticetest.FortID, "", "*"} {
					in := noticetest.Publish("rollout", 1)
					in.FortId = fort
					tc.p.expect(t, caller, "PUT", putNotice+"rollout", []byte(s.Body(t, in)), tc.want)
				}
				unsigned := tc.p.send(t, caller, "PUT", putNotice+"rollout", []byte(`{"title":"x","body":"y"}`)).Code
				if unsigned == http.StatusOK {
					t.Errorf("%s: %s published without a signature", name, caller)
				}
			}
			tc.p.sees(t, "user")
		}
	})

	t.Run("refuses what is not valid", func(t *testing.T) {
		t.Parallel()
		s, stranger := noticetest.NewSigner(t, "k1", ops), noticetest.NewSigner(t, "k1", ops)
		p := startNoticePylon(t, path(t), noticetest.FortID, s)
		change := func(f func(*pylonv1.MaintenanceNoticePayload)) []byte {
			in := noticetest.Publish("rollout", 1)
			f(in)
			return []byte(s.Body(t, in))
		}
		raw := s.Payload(t, noticetest.Publish("rollout", 1))
		unknown, err := wire.Marshal(s.Sign(append([]byte(`{"details_url":"https://x.example",`), raw[1:]...)))
		if err != nil {
			t.Fatal(err)
		}
		for name, tc := range map[string]struct {
			body []byte
			want int
		}{
			"signature":             {[]byte(stranger.Body(t, noticetest.Publish("rollout", 1))), http.StatusForbidden},
			"unsigned":              {raw, http.StatusBadRequest},
			"unknown payload field": {unknown, http.StatusBadRequest},
			"fort":                  {change(func(p *pylonv1.MaintenanceNoticePayload) { p.FortId = "fort-2" }), http.StatusForbidden},
			"wildcard":              {change(func(p *pylonv1.MaintenanceNoticePayload) { p.FortId = "*" }), http.StatusForbidden},
			"ID of the path":        {change(func(p *pylonv1.MaintenanceNoticePayload) { p.NoticeId = "other" }), http.StatusBadRequest},
			"control character":     {change(func(p *pylonv1.MaintenanceNoticePayload) { p.Title = "a\x1b[1m" }), http.StatusBadRequest},
			"bidi override":         {change(func(p *pylonv1.MaintenanceNoticePayload) { p.Body = "a\u202eb" }), http.StatusBadRequest},
			"expired":               {change(func(p *pylonv1.MaintenanceNoticePayload) { p.ExpiresAt = timestamppb.Now() }), http.StatusBadRequest},
		} {
			for _, caller := range []string{"op", "super"} {
				if rr := p.send(t, caller, "PUT", putNotice+"rollout", tc.body); rr.Code != tc.want {
					t.Errorf("%s as %s = %d %s, want %d", name, caller, rr.Code, rr.Body, tc.want)
				}
			}
		}
		p.sees(t, "user")
		for i := range domain.MaxMaintenanceNotices {
			p.put(t, s, noticetest.Publish(fmt.Sprint("n", i), 1), http.StatusOK)
		}
		p.put(t, s, noticetest.Publish("rollout", 1), http.StatusTooManyRequests)
		p.put(t, s, noticetest.Revoke("n0", 2), http.StatusOK)
		p.put(t, s, noticetest.Publish("rollout", 1), http.StatusOK)
	})

	t.Run("the sender can only send", func(t *testing.T) {
		t.Parallel()
		s := noticetest.NewSigner(t, "k1", ops)
		p := startNoticePylon(t, path(t), noticetest.FortID, s)
		all := append(routesUnder(t, "/api/"), routesUnder(t, "/v1/")...)
		for _, r := range [][2]string{{"GET", "/api/services"}, {"GET", noticesPath}, {"POST", noticesPath + "/x/dismiss"}, {"PUT", putNotice + "x"},
			{"GET", "/v1/previews/x/proxy/xnothing"}, {"PUT", fortIcon}, {"GET", adminRenewal}, {"GET", "/api/admin/endpoints"}, {"GET", "/v1/routes"}} {
			if !slices.Contains(all, r) {
				t.Errorf("found no route %v in %v", r, all)
			}
		}
		all = append(all, [2]string{"DELETE", putNotice + "x"}, [2]string{"GET", putNotice + "x"}, [2]string{"PUT", putNotice + "x/y"}, [2]string{"GET", "/api/no-such-route"})
		revision := uint64(0)
		for name, tc := range map[string]struct{ caller, principalType, principal string }{
			"user":        {"user", "user", "alice"},
			"subject":     {"member", "user", "sub:4"},
			"certificate": {worker, "mtls", "agt_worker"},
		} {
			body := func() []byte { return []byte(s.Body(t, noticetest.Publish("rollout", revision+1))) }
			// Reading gives no right to publish, and neither do the other narrow roles.
			p.expect(t, tc.caller, "GET", noticesPath, nil, http.StatusOK)
			p.expect(t, tc.caller, "PUT", putNotice+"rollout", body(), http.StatusForbidden)
			icon := p.grantRole(t, "op", tc.principalType, tc.principal, "fort_icon")
			p.expect(t, tc.caller, "PUT", putNotice+"rollout", body(), http.StatusForbidden)
			sender := p.grantRole(t, "op", tc.principalType, tc.principal, "maintenance_notice")
			p.expect(t, tc.caller, "GET", "/api/services", nil, http.StatusOK) // with another role it may read
			p.expect(t, "op", "DELETE", "/api/admin/policy/grants/"+icon, nil, http.StatusNoContent)

			for _, r := range all {
				if r[1] == "/v1/health" || r[1] == "/api/discovery" || r == [2]string{"PUT", putNotice + "x"} {
					continue
				}
				if rr := p.send(t, tc.caller, r[0], r[1], []byte("{}")); rr.Code != http.StatusForbidden {
					t.Errorf("%s: %s %s = %d, want 403", name, r[0], r[1], rr.Code)
				}
			}
			p.expect(t, tc.caller, "PUT", putNotice+"rollout", body(), http.StatusOK)
			revision++
			p.expect(t, tc.caller, "PUT", putNotice+"rollout", []byte(s.Body(t, noticetest.Revoke("rollout", revision+1))), http.StatusOK)
			revision++
			p.expect(t, "op", "DELETE", "/api/admin/policy/grants/"+sender, nil, http.StatusNoContent)
			p.expect(t, tc.caller, "GET", "/api/services", nil, http.StatusOK)
			p.expect(t, tc.caller, "PUT", putNotice+"rollout", body(), http.StatusForbidden)
		}
		// The role takes nothing from who has a higher one.
		p.grantRole(t, "op", "group", "agent-operations", "maintenance_notice")
		p.expect(t, "op", "GET", "/api/admin/services", nil, http.StatusOK)
		p.expect(t, "super", "PUT", putNotice+"rollout", []byte(s.Body(t, noticetest.Publish("rollout", revision+1))), http.StatusOK)
	})

	t.Run("a sender of the startup configuration", func(t *testing.T) {
		t.Parallel()
		db, s := path(t), noticetest.NewSigner(t, "k1", ops)
		pinned := []domain.PrincipalRef{{Type: domain.PrincipalMTLS, Principal: "agt_worker"}, {Type: domain.PrincipalMTLS, Principal: "alice"}}
		p := startPinnedPylon(t, db, noticetest.FortID, pinned, s)
		all := append(routesUnder(t, "/api/"), routesUnder(t, "/v1/")...)
		all = append(all, [2]string{"DELETE", putNotice + "x"}, [2]string{"GET", putNotice + "x"}, [2]string{"GET", "/api/no-such-route"})
		revision := uint64(0)
		sendsOnly := func(policy string) {
			t.Helper()
			for _, r := range all {
				if r[1] == "/v1/health" || r[1] == "/api/discovery" || r == [2]string{"PUT", putNotice + "x"} {
					continue
				}
				if rr := p.send(t, worker, r[0], r[1], []byte("{}")); rr.Code != http.StatusForbidden {
					t.Errorf("%s: %s %s = %d, want 403", policy, r[0], r[1], rr.Code)
				}
			}
			revision++
			p.expect(t, worker, "PUT", putNotice+"rollout", []byte(s.Body(t, noticetest.Publish("rollout", revision))), http.StatusOK)
			p.sees(t, "user", fmt.Sprint("rollout@", revision))
			revision++
			p.expect(t, worker, "PUT", putNotice+"rollout", []byte(s.Body(t, noticetest.Revoke("rollout", revision))), http.StatusOK)
			p.sees(t, "user")
		}
		sendsOnly("no grants")

		// The signature counts for it too, and a signature alone for nobody.
		body := []byte(s.Body(t, noticetest.Publish("other", 1)))
		stranger := noticetest.NewSigner(t, "k1", ops)
		p.expect(t, worker, "PUT", putNotice+"other", []byte(stranger.Body(t, noticetest.Publish("other", 1))), http.StatusForbidden)
		p.expect(t, worker, "PUT", putNotice+"other", s.Payload(t, noticetest.Publish("other", 1)), http.StatusBadRequest)
		p.expect(t, "", "PUT", putNotice+"other", body, http.StatusUnauthorized)
		p.expect(t, "user", "PUT", putNotice+"other", body, http.StatusForbidden) // alice, but not by certificate

		var grants []string
		for _, role := range []string{"fort_icon", "certificate_renewal", "maintenance_notice", "operator", "super_admin"} {
			grants = append(grants, p.grantRole(t, "super", "mtls", "agt_worker", role))
			sendsOnly("also " + role)
		}
		const members = "/api/admin/policy/groups/agent-operations/members"
		p.expect(t, "super", "POST", members, []byte(`{"principal_type":"mtls","principal":"agt_worker"}`), http.StatusCreated)
		sendsOnly("also in agent-operations")
		p = startPinnedPylon(t, db, noticetest.FortID, pinned, s)
		sendsOnly("after a restart")
		for _, id := range grants {
			p.expect(t, "super", "DELETE", "/api/admin/policy/grants/"+id, nil, http.StatusNoContent)
		}
		p.expect(t, "super", "DELETE", members+"/agt_worker?principal_type=mtls", nil, http.StatusNoContent)
		sendsOnly("grants deleted")

		// Everybody else is as before.
		p.expect(t, "op", "GET", "/api/admin/services", nil, http.StatusOK)
		p.put(t, s, noticetest.Publish("other", 1), http.StatusOK)
		p.dismiss(t, "user", "other", ops, 1, http.StatusNoContent)
		p.sees(t, "user")
		p.sees(t, "op", "other@1")

		// Without the option, or with another name, the certificate has no role.
		p = startPinnedPylon(t, db, noticetest.FortID, pinned[1:], s)
		p.expect(t, worker, "PUT", putNotice+"other", []byte(s.Body(t, noticetest.Publish("other", 2))), http.StatusForbidden)
		p.sees(t, worker, "other@1")
	})

	t.Run("dismissals", func(t *testing.T) {
		t.Parallel()
		db, s := path(t), noticetest.NewSigner(t, "k1", ops)
		p := startNoticePylon(t, db, noticetest.FortID, s)
		p.put(t, s, noticetest.Publish("rollout", 2), http.StatusOK)
		p.put(t, s, noticetest.Revoke("gone", 2), http.StatusOK)
		for _, revision := range []uint64{0, 1, 3, math.MaxUint64} {
			p.dismiss(t, "user", "rollout", ops, revision, http.StatusNotFound)
		}
		p.dismiss(t, "user", "unknown", ops, 2, http.StatusNotFound)
		p.dismiss(t, "user", "gone", ops, 2, http.StatusNotFound)
		p.dismiss(t, "user", "rollout", "somebody", 2, http.StatusNotFound)
		p.expect(t, "user", "POST", noticesPath+"/rollout/dismiss", []byte(`{"issuer":"`+ops+`","revision":"2","caller_key":"oidc:https%3A%2F%2Fid.example:2"}`), http.StatusBadRequest)
		p.sees(t, "user", "rollout@2")

		p.dismiss(t, "user", "rollout", ops, 2, http.StatusNoContent)
		p.dismiss(t, worker, "rollout", ops, 2, http.StatusNoContent)
		for range 2 {
			p.sees(t, "user")
			p.sees(t, worker)
			p.sees(t, "member", "rollout@2")
			p = startNoticePylon(t, db, noticetest.FortID, s)
		}
		p.put(t, s, noticetest.Publish("rollout", 3), http.StatusOK)
		p.sees(t, "user", "rollout@3")
		p.sees(t, worker, "rollout@3")
		p.dismiss(t, "user", "rollout", ops, 3, http.StatusNoContent)
		p.put(t, s, noticetest.Revoke("rollout", 4), http.StatusOK)
		p.put(t, s, noticetest.Publish("rollout", 5), http.StatusOK)
		p.sees(t, "user", "rollout@5")
	})

	t.Run("dismissals of one subject and one ID at two issuers", func(t *testing.T) {
		t.Parallel()
		const partner = "example-partner"
		db, s, other := path(t), noticetest.NewSigner(t, "k1", ops), noticetest.NewSigner(t, "k2", partner)
		p := startNoticePylon(t, db, noticetest.FortID, s, other)
		now := time.Now()
		for i, signer := range []noticetest.Signer{other, s} { // the newest is listed first
			in := noticetest.Publish("rollout", 2)
			in.PublishedAt = timestamppb.New(now.Add(time.Duration(i-2) * time.Second))
			p.put(t, signer, in, http.StatusOK)
		}
		// left checks whose notices the caller still sees.
		left := func(caller string, want ...string) {
			t.Helper()
			var got []string
			for _, n := range p.sees(t, caller, slices.Repeat([]string{"rollout@2"}, len(want))...) {
				got = append(got, n.Issuer)
			}
			if !slices.Equal(got, want) {
				t.Errorf("%s sees the notices of %v, want %v", caller, got, want)
			}
		}
		left("user", ops, partner)
		p.dismiss(t, "user", "rollout", ops, 2, http.StatusNoContent)
		for range 2 {
			left("user", partner)
			left("namesake", ops, partner)
			p = startNoticePylon(t, db, noticetest.FortID, s, other)
		}
		p.dismiss(t, "namesake", "rollout", partner, 2, http.StatusNoContent)
		left("user", partner)
		left("namesake", ops)
		p.dismiss(t, "anonymous", "rollout", ops, 2, http.StatusForbidden)
	})
}
