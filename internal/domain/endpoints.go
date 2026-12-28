// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	endpointProtocols = []string{"http", "https", "tcp", "tls", "udp"}
	sourceName        = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	endpointHost      = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
)

// EndpointReport is what a source says it runs now.
type EndpointReport struct {
	// Endpoints have no ID. One without a ProjectID gets no entry.
	Endpoints []Endpoint
	// Refs holds every SourceRef the source knows, also those without
	// endpoints.
	Refs map[string]bool
	// Complete is set when anything not reported is gone. Without it, part of
	// the source didn't answer.
	Complete bool
}

// ValidSource reports whether name can be the source of an endpoint.
func ValidSource(name string) bool { return sourceName.MatchString(name) }

// EndpointURL is the URL of an endpoint at address, a host and port, or empty
// for none. It reports false for an unknown protocol or a bad address.
func EndpointURL(protocol, address string) (string, bool) {
	if !slices.Contains(endpointProtocols, protocol) {
		return "", false
	}
	if address != "" {
		host, port, err := net.SplitHostPort(address)
		if err != nil || !ValidHost(host) {
			return "", false
		}
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return "", false
		}
	}
	return protocol + "://" + address, true
}

// ValidHost reports whether host is an address or name of one host.
func ValidHost(host string) bool {
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Zone() == "" && !a.IsUnspecified() && !a.IsMulticast()
	}
	return len(host) <= 253 && endpointHost.MatchString(strings.ToLower(host))
}

// Protocol is the protocol in the endpoint's URL.
func (e Endpoint) Protocol() string { p, _, _ := strings.Cut(e.URL, "://"); return p }

// Address is the host and port in the endpoint's URL, or empty while there is
// none.
func (e Endpoint) Address() string { _, a, _ := strings.Cut(e.URL, "://"); return a }

// ServesUI reports whether the endpoint belongs in discovery now.
func (e Endpoint) ServesUI() bool {
	return e.Serving() && slices.Contains(e.Roles, RoleUI) && (e.Protocol() == "http" || e.Protocol() == "https")
}
