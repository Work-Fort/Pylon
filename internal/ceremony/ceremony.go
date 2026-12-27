// SPDX-License-Identifier: Apache-2.0

// Package ceremony checks ceremony origins (pylon.v1 ceremony_origin.proto), and
// that their hosts serve nothing else. It compares hosts, not origins, because
// cookies ignore ports.
package ceremony

import (
	"errors"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/net/idna"

	"github.com/Work-Fort/Pylon/internal/domain"
)

var (
	id       = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	hostName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
	// ipLabel matches a last label with which browsers read a host as an IPv4
	// address, such as those of 127.1 and 0x7f000001.
	ipLabel = regexp.MustCompile(`^([0-9]+|0x[0-9a-f]*)$`)
)

// CheckID reports why s can't be the ID of a ceremony origin.
func CheckID(s string) error {
	if !id.MatchString(s) {
		return errors.New("id must be 1-64 lowercase letters, digits, '_' or '-', and begin with a letter or digit")
	}
	return nil
}

// CheckOrigin reports why raw isn't a canonical https origin with a host name.
func CheckOrigin(raw string) error {
	bad := errors.New("origin must be https://<host> or https://<host>:<port> with a lowercase host name, " +
		"without the default port, a path, a query, a fragment or credentials")
	u, err := url.Parse(raw)
	if err != nil {
		return bad // err would repeat the value
	}
	host := u.Hostname()
	if len(host) > 253 || !hostName.MatchString(host) || ipLabel.MatchString(host[strings.LastIndex(host, ".")+1:]) {
		return bad
	}
	canonical := "https://" + host
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 || n == 443 {
			return bad
		}
		canonical += ":" + strconv.FormatUint(n, 10)
	}
	if raw != canonical {
		return bad
	}
	return nil
}

// CheckRPID reports why rpID can't go with origin, which passed CheckOrigin.
func CheckRPID(rpID, origin string) error {
	if rpID == "" || rpID != Host(origin) {
		return errors.New("rp_id must be exactly the host name in origin")
	}
	return nil
}

// Host returns the host of a URL as browsers compare it: in lowercase ASCII and
// without a trailing dot. It returns "" for a URL without a host.
func Host(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	return canonicalHost(u.Hostname())
}

func canonicalHost(host string) string {
	if ascii, err := idna.Lookup.ToASCII(host); err == nil {
		host = ascii
	}
	return strings.TrimRight(strings.ToLower(host), ".")
}

// Related reports whether host is parent, or above or below it. An empty name is
// related to nothing.
func Related(host, parent string) bool {
	host, parent = canonicalHost(host), canonicalHost(parent)
	return host != "" && parent != "" &&
		(host == parent || strings.HasSuffix(host, "."+parent) || strings.HasSuffix(parent, "."+host))
}

// CheckURLs returns domain.ErrCeremonyHost if one of urls, of which some may be
// empty, is on the host of one of origins.
func CheckURLs(origins []domain.CeremonyOrigin, urls ...string) error {
	taken := map[string]bool{}
	for _, o := range origins {
		taken[Host(o.Origin)] = true
	}
	for _, u := range urls {
		if h := Host(u); h != "" && taken[h] {
			return domain.ErrCeremonyHost
		}
	}
	return nil
}

// CheckDomain returns domain.ErrCeremonyHost if the host of one of origins is
// the app domain, or above or below it. An empty domain is related to nothing.
func CheckDomain(origins []domain.CeremonyOrigin, appDomain string) error {
	for _, o := range origins {
		if Related(Host(o.Origin), appDomain) {
			return domain.ErrCeremonyHost
		}
	}
	return nil
}
