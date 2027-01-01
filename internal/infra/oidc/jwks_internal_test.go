// SPDX-License-Identifier: Apache-2.0
package oidc

import (
	"strings"
	"testing"
)

func TestParseJWKS_SkipsUnknownKeys(t *testing.T) {
	const (
		good    = `{"kty":"OKP","crv":"Ed25519","kid":"good","alg":"EdDSA","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}`
		alg     = `{"kty":"OKP","crv":"Ed25519","kid":"alg","alg":"FOO","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}`
		curve   = `{"kty":"EC","crv":"secp256k1","kid":"curve","x":"eb5mfvncu6xVoGKVzocLBwKb_NstzijZWfKBWxb4F5g","y":"SDradyajxGVdpPv8DhEIqP0XtEimhVQZnEfQj_sQ1Lg"}`
		keyType = `{"kty":"FOO","kid":"type"}`
	)
	set, err := parseJWKS([]byte(`{"keys":[` + strings.Join([]string{alg, curve, good, keyType}, ",") + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := set.LookupKeyID("good"); !ok || set.Len() != 1 {
		t.Errorf("got %d keys, good key present %t; want only the good key", set.Len(), ok)
	}
	for name, raw := range map[string]string{"no usable key": `{"keys":[` + alg + `]}`, "not JSON": `<html>`} {
		if _, err := parseJWKS([]byte(raw)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}
