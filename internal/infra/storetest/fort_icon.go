// SPDX-License-Identifier: Apache-2.0
package storetest

import (
	"bytes"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Pylon/internal/domain"
)

func testFortIcon(t *testing.T, newDB New) {
	ctx, open := t.Context(), newDB(t)
	s := open(t)
	unset := func(when string) {
		t.Helper()
		if got, err := s.GetFortIcon(ctx); !errors.Is(err, domain.ErrNotFound) || got != (domain.FortIcon{}) {
			t.Errorf("%s: %+v, %v, want ErrNotFound", when, got, err)
		}
		if png, _, err := s.GetFortIconImage(ctx, 64); !errors.Is(err, domain.ErrNotFound) || png != nil {
			t.Errorf("%s: image of %d bytes, %v, want ErrNotFound", when, len(png), err)
		}
		must(t, s.DeleteFortIcon(ctx)) // idempotent
	}

	unset("new store")
	for i, by := range []string{"sub:1", "mtls:jobs", "sub:2"} {
		images, hash := domain.FortIconImages{}, strings.Repeat(strconv.Itoa(i), 64)
		for _, size := range domain.FortIconSizes() {
			images[size] = make([]byte, size*size) // every byte value, and as large as real ones
			for at := range images[size] {
				images[size][at] = byte(at + size + i)
			}
		}
		put, err := s.PutFortIcon(ctx, hash, by, images)
		must(t, err)
		if put.SHA256 != hash || put.UpdatedBy != by || time.Since(put.UpdatedAt) > time.Minute {
			t.Errorf("put = %+v", put)
		}
		reopened := open(t)
		if got, err := reopened.GetFortIcon(ctx); err != nil || got.SHA256 != hash || got.UpdatedBy != by || !got.UpdatedAt.Equal(put.UpdatedAt) {
			t.Errorf("after reopening: %+v, %v; want %+v", got, err, put)
		}
		for _, size := range domain.FortIconSizes() {
			if png, of, err := reopened.GetFortIconImage(ctx, size); err != nil || of != hash || !bytes.Equal(png, images[size]) {
				t.Errorf("size %d: %d bytes of %s, %v; want the %d bytes stored", size, len(png), of, err, len(images[size]))
			}
		}
		if _, _, err := s.GetFortIconImage(ctx, 17); !errors.Is(err, domain.ErrNotFound) {
			t.Errorf("another size: %v, want ErrNotFound", err)
		}
	}

	// A failed change leaves all of the old icon: NULL isn't a picture.
	before, err := s.GetFortIcon(ctx)
	must(t, err)
	if _, err := s.PutFortIcon(ctx, "new", "sub:3", domain.FortIconImages{16: []byte("x"), 64: nil}); err == nil {
		t.Error("stored an icon without a picture")
	}
	if got, err := s.GetFortIcon(ctx); err != nil || got != before {
		t.Errorf("after a failed put: %+v, %v; want %+v", got, err, before)
	}
	if png, of, err := s.GetFortIconImage(ctx, 16); err != nil || of != before.SHA256 || len(png) < 2 {
		t.Errorf("after a failed put: %d bytes of %s, %v", len(png), of, err)
	}

	must(t, s.DeleteFortIcon(ctx))
	unset("after delete")
}

// Operators give and take the narrow roles, and they protect no super admin.
func testNarrowGrants(t *testing.T, newDB New) {
	ctx := t.Context()
	s := newDB(t)(t)
	for _, role := range []string{"fort_icon", "certificate_renewal", "maintenance_notice"} {
		for _, principalType := range []string{"user", "mtls", "group"} {
			g, err := s.CreateGrant(ctx, domain.Grant{PrincipalType: principalType, Principal: "designer", Role: role})
			must(t, err)
			if grants, err := s.ListGrants(ctx); err != nil || len(grants) != 1 || grants[0] != g || g.Role != role {
				t.Errorf("%s for %s: stored %+v, %v; want %+v", role, principalType, grants, err, g)
			}
			if _, err := s.CreateGrant(ctx, g); !errors.Is(err, domain.ErrConflict) {
				t.Errorf("%s for %s twice: %v, want ErrConflict", role, principalType, err)
			}
			m := domain.GroupMember{Group: "designer", PrincipalType: "user", Principal: "ann"}
			_, err = s.AddGroupMember(ctx, m, domain.RoleOperator)
			must(t, err)
			must(t, s.RemoveGroupMember(ctx, m.Group, m.PrincipalType, m.Principal, domain.RoleOperator, true))
			must(t, s.DeleteGrant(ctx, g.ID, domain.RoleOperator, true))
		}
	}
	// A super admin with a narrow role is still the last one.
	root, err := s.CreateGrant(ctx, domain.Grant{PrincipalType: "user", Principal: "root", Role: "super_admin"})
	must(t, err)
	for _, principal := range []string{"root", "ann"} {
		_, err = s.CreateGrant(ctx, domain.Grant{PrincipalType: "user", Principal: principal, Role: "certificate_renewal"})
		must(t, err)
	}
	if err := s.DeleteGrant(ctx, root.ID, domain.RoleSuperAdmin, true); !errors.Is(err, domain.ErrLastSuperAdmin) {
		t.Errorf("delete the last super admin: %v, want ErrLastSuperAdmin", err)
	}
	if _, err := s.CreateGrant(ctx, domain.Grant{PrincipalType: "user", Principal: "a", Role: "nobody"}); err == nil {
		t.Error("stored an unknown role")
	}
}
