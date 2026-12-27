// SPDX-License-Identifier: Apache-2.0
package ceremony

import (
	"errors"
	"strings"
	"testing"

	"github.com/Work-Fort/Pylon/internal/domain"
)

func TestCheckID(t *testing.T) {
	for _, good := range []string{"a", "0", "keys", "my_keys-2", strings.Repeat("k", 64)} {
		if err := CheckID(good); err != nil {
			t.Errorf("%q: %v", good, err)
		}
	}
	for _, bad := range []string{"", "Keys", "-keys", "_keys", "ke ys", "keys\n", "kéys", strings.Repeat("k", 65)} {
		if CheckID(bad) == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestCheckOrigin(t *testing.T) {
	for _, good := range []string{
		"https://keys.fort.example", "https://keys.fort.example:8443", "https://keys.fort.example:80", "https://example", "https://xn--bcher-kva.example",
	} {
		if err := CheckOrigin(good); err != nil {
			t.Errorf("%q: %v", good, err)
		}
	}
	for _, bad := range []string{
		"", "keys.fort.example", "//keys.fort.example", "http://keys.fort.example", "HTTPS://keys.fort.example", "https://",
		"https://Keys.fort.example", "https://keys.fort.example.", "https://keys..example", "https://-keys.example", "https://ke_ys.example",
		"https://*.fort.example", "https://bücher.example", "https://keys%2efort.example", " https://keys.fort.example", "https://keys.fort.example\n",
		"https://keys.fort.example:", "https://keys.fort.example:443", "https://keys.fort.example:0", "https://keys.fort.example:08443", "https://keys.fort.example:65536",
		"https://keys.fort.example/", "https://keys.fort.example/start", "https://keys.fort.example?", "https://keys.fort.example?x=1",
		"https://keys.fort.example#", "https://keys.fort.example#x", "https://user@keys.fort.example", "https://user:pw@keys.fort.example", "https://@keys.fort.example",
		"https://192.0.2.1", "https://[2001:db8::1]", "https://127.1", "https://2130706433", "https://0x7f000001", "https://0x7f.0x1", "https://keys.0x",
		"https://" + strings.Repeat("a.", 126) + "example",
	} {
		err := CheckOrigin(bad)
		if err == nil {
			t.Errorf("%q was accepted", bad)
		} else if len(bad) > 8 && strings.Contains(err.Error(), bad) {
			t.Errorf("the error repeats %q", bad)
		}
	}
}

func TestCheckRPID(t *testing.T) {
	const origin = "https://keys.fort.example:8443"
	if err := CheckRPID("keys.fort.example", origin); err != nil {
		t.Error(err)
	}
	for _, bad := range []string{"", "fort.example", "example", "a.keys.fort.example", "other.example", "Keys.fort.example", "keys.fort.example.", "keys.fort.example:8443", "192.0.2.1"} {
		if CheckRPID(bad, origin) == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestHostsAreComparedAsBrowsersDo(t *testing.T) {
	origins := []domain.CeremonyOrigin{{Origin: "https://xn--bcher-kva.example:8443"}, {Origin: "https://keys.fort.example"}}
	for _, taken := range []string{
		"https://keys.fort.example", "http://KEYS.fort.example:1/x?y", "https://keys.fort.example.", "https://bücher.example", "https://BÜCHER.example", " https://keys.fort.example ",
	} {
		if err := CheckURLs(origins, "", "https://fort.example", taken); !errors.Is(err, domain.ErrCeremonyHost) {
			t.Errorf("%q: %v", taken, err)
		}
	}
	if err := CheckURLs(origins, "", "https://fort.example", "https://a.keys.fort.example", "https://evilkeys.fort.example", "http://127.0.0.1:1"); err != nil {
		t.Error(err)
	}
	for d, taken := range map[string]bool{
		"": false, "keys.fort.example": true, "fort.example": true, "a.keys.fort.example": true, "example": true, "apps.fort.example": false, "rt.example": false,
	} {
		if err := CheckDomain(origins[1:], d); (err != nil) != taken {
			t.Errorf("app domain %q: %v", d, err)
		}
	}
}
