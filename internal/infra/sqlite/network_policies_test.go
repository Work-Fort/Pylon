// SPDX-License-Identifier: Apache-2.0
package sqlite_test

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/Work-Fort/Pylon/internal/domain"
)

func netPolicy(name string, cidrs ...string) domain.NetworkPolicy {
	ts := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	p := domain.NetworkPolicy{Name: name, Revision: 1, CreatedAt: ts, UpdatedAt: ts}
	for _, c := range cidrs {
		p.Networks = append(p.Networks, netip.MustParsePrefix(c))
	}
	return p
}

func TestNetworkPolicyRecords(t *testing.T) {
	ctx, path := context.Background(), filepath.Join(t.TempDir(), "pylon.db")
	s := open(t, path)
	lab := netPolicy("lab", "10.1.0.0/16", "fd00::/8")
	for _, p := range []domain.NetworkPolicy{lab, netPolicy("a", "127.0.0.1/32")} {
		if err := s.CreateNetworkPolicy(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.CreateNetworkPolicy(ctx, lab); !errors.Is(err, domain.ErrConflict) {
		t.Errorf("same name again: %v", err)
	}
	lab.Networks, lab.Revision, lab.UpdatedAt = lab.Networks[:1], 2, lab.UpdatedAt.Add(time.Hour)
	if err := s.UpdateNetworkPolicy(ctx, lab); err != nil {
		t.Fatal(err)
	}
	s.Close()

	s = open(t, path)
	if got, err := s.GetNetworkPolicy(ctx, "lab"); err != nil || !reflect.DeepEqual(got, lab) {
		t.Errorf("got %+v, %v; want %+v", got, err, lab)
	}
	if list, err := s.ListNetworkPolicies(ctx); err != nil || len(list) != 2 || list[0].Name != "a" {
		t.Errorf("list: %+v %v", list, err)
	}
	if err := s.DeleteNetworkPolicy(ctx, "lab"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetNetworkPolicy(ctx, "lab"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("get deleted: %v", err)
	}
	if err := s.UpdateNetworkPolicy(ctx, lab); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("update deleted: %v", err)
	}
	if err := s.DeleteNetworkPolicy(ctx, "lab"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("delete deleted: %v", err)
	}
}

func TestImportNetworkPoliciesAfterCreate(t *testing.T) {
	ctx := context.Background()
	s := open(t, filepath.Join(t.TempDir(), "pylon.db"))
	if ok, err := s.ImportNetworkPolicies(ctx, nil); err != nil || ok {
		t.Fatalf("empty import: %v %v", ok, err)
	}
	if err := s.CreateNetworkPolicy(ctx, netPolicy("a", "10.0.0.0/8")); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteNetworkPolicy(ctx, "a"); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.ImportNetworkPolicies(ctx, []domain.NetworkPolicy{netPolicy("b", "10.0.0.0/8")}); err != nil || ok {
		t.Errorf("import after an operator set policies: %v %v", ok, err)
	}
}
