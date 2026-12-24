// SPDX-License-Identifier: Apache-2.0
package certs

import "testing"

func TestCleanHidesAddresses(t *testing.T) {
	for in, want := range map[string]string{
		"dial tcp 10.1.2.3:443: connect: connection refused": "dial tcp (address): connect: connection refused",
		"10.1.2.3: Timeout during connect":                   "(address): Timeout during connect",
		"no answer from 10.1.2.3.":                           "no answer from (address).",
		"10.1.2.3:443:connect failed":                        "(address):connect failed",
		"dial tcp [fd00:1::2]:443: refused":                  "dial tcp [(address)]:443: refused",
		"fd00::1: Timeout":                                   "(address): Timeout",
		"fd00:1:2:3:4:5:6:7, refused":                        "(address), refused",
		"from ::ffff:10.1.2.3":                               "from ::ffff:(address)",
		"at 12:30:45 app.example.com said\n no: beef:cafe":   "at 12:30:45 app.example.com said no: beef:cafe",
	} {
		if got := clean(in); got != want {
			t.Errorf("clean(%q) = %q, want %q", in, got, want)
		}
	}
}
