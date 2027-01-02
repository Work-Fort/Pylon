// SPDX-License-Identifier: Apache-2.0
package storetest

import (
	"errors"
	"testing"

	"github.com/Work-Fort/Pylon/internal/domain"
)

func testJWKS(t *testing.T, newDB New) {
	ctx, open := t.Context(), newDB(t)
	s := open(t)
	if got, err := s.GetJWKS(ctx, "a"); !errors.Is(err, domain.ErrNotFound) || got != nil {
		t.Errorf("new store: %q, %v; want ErrNotFound", got, err)
	}
	must(t, s.PutJWKS(ctx, "b", []byte(`{"keys":[]}`)))
	// The bytes are kept as they are, also those that are no valid text.
	for _, jwks := range []string{`{"keys":[{"kid":"1"}]}`, "{\"keys\": [], \"x\": \"\xff\x00\"}\n"} {
		must(t, s.PutJWKS(ctx, "a", []byte(jwks)))
		if got, err := open(t).GetJWKS(ctx, "a"); err != nil || string(got) != jwks {
			t.Errorf("after reopening: %q, %v; want %q", got, err, jwks)
		}
	}
	if got, err := s.GetJWKS(ctx, "b"); err != nil || string(got) != `{"keys":[]}` {
		t.Errorf("the other key: %q, %v", got, err)
	}
}
