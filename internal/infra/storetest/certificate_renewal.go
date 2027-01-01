// SPDX-License-Identifier: Apache-2.0
package storetest

import (
	"errors"
	"testing"

	"github.com/Work-Fort/Pylon/internal/domain"
)

func testCertificateRenewal(t *testing.T, newDB New) {
	ctx, open := t.Context(), newDB(t)
	s := open(t)
	unset := func(when string) {
		t.Helper()
		if got, err := s.GetCertificateRenewal(ctx); !errors.Is(err, domain.ErrNotFound) || got != nil {
			t.Errorf("%s: get = %s, %v, want ErrNotFound", when, got, err)
		}
		if err := s.DeleteCertificateRenewal(ctx); !errors.Is(err, domain.ErrNotFound) {
			t.Errorf("%s: delete = %v, want ErrNotFound", when, err)
		}
	}

	unset("new store")
	for _, descriptor := range []string{`{"fort":"a"}`, `{"fort":"\u0000 <é>","scopes":["renew"]}`} {
		must(t, s.PutCertificateRenewal(ctx, []byte(descriptor)))
		if got, err := open(t).GetCertificateRenewal(ctx); err != nil || string(got) != descriptor {
			t.Errorf("after reopening: %s, %v; want %s", got, err, descriptor)
		}
	}
	must(t, s.DeleteCertificateRenewal(ctx))
	unset("after delete")
}
