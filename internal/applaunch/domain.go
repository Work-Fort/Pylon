// SPDX-License-Identifier: Apache-2.0

// Package applaunch checks the domain that holds the origins of launched apps.
package applaunch

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// maxDomain leaves room for the longest label and a dot in a 253-character host
// name.
const maxDomain = 253 - 63 - 1

var (
	dnsLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	numeric  = regexp.MustCompile(`^[0-9]+$`)
)

// CheckDomain reports why domain can't be the parent of all app addresses.
// Pages of apps run code Pylon doesn't trust, so the domain must be unrelated
// to the hosts of fortURLs: neither the same, nor above, nor below, nor on the
// same site, because browsers send SameSite cookies between hosts of one site.
func CheckDomain(domain string, fortURLs []string) error {
	labels := strings.Split(domain, ".")
	for _, l := range labels {
		if !dnsLabel.MatchString(l) {
			return errors.New("must be a lowercase host name without scheme, port, path, wildcard or leading or trailing dot")
		}
	}
	if len(labels) < 2 || numeric.MatchString(labels[len(labels)-1]) {
		return errors.New("must be a domain name with at least two labels")
	}
	if len(domain) > maxDomain {
		return fmt.Errorf("must be at most %d characters", maxDomain)
	}
	for _, raw := range fortURLs {
		host, err := hostOf(raw)
		if err != nil {
			return err
		}
		if host == domain || strings.HasSuffix(host, "."+domain) || strings.HasSuffix(domain, "."+host) {
			return fmt.Errorf("must not equal, contain or be under %q, a host this fort uses", host)
		}
		if site := siteOf(domain); site != "" && site == siteOf(host) {
			return fmt.Errorf("must not be on the same site (%s) as %q, a host this fort uses", site, host)
		}
	}
	return nil
}

// CheckLocal reports why apps can't have addresses under localhost: a page there
// must not be on the site of any host of fortURLs.
func CheckLocal(fortURLs []string) error {
	for _, raw := range fortURLs {
		host, err := hostOf(raw)
		if err != nil {
			return err
		}
		if host == "localhost" || strings.HasSuffix(host, ".localhost") {
			return fmt.Errorf("can't be used while the fort has a URL on %q, because apps get addresses under localhost: use 127.0.0.1 in the issuer and in service URLs", host)
		}
	}
	return nil
}

// siteOf returns the registrable domain of host by the public suffix list, or
// "" when it has none: an IP address, a single label or a public suffix.
func siteOf(host string) string {
	if net.ParseIP(host) != nil {
		return ""
	}
	site, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return ""
	}
	return site
}

// hostOf returns the lowercase host name of a configured URL. It never
// includes the URL in an error, because it may carry credentials.
func hostOf(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if !strings.Contains(raw, "://") {
		raw = "//" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("can't be compared with the fort's URLs: one of them is not a valid URL")
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" {
		return "", errors.New("can't be compared with the fort's URLs: one of them has no host")
	}
	for _, r := range host {
		if r > 127 {
			return "", fmt.Errorf("can't be compared with %q: write that host in its ASCII (xn--) form", host)
		}
	}
	return host, nil
}
