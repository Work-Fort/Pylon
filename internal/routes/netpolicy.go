// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
)

// NetworkPolicies are the network access policies raw socket routes (tcp,
// tls and udp) name in Access.policy_ref. Each policy lists the source
// networks allowed to connect. A policy_ref that isn't here lets nobody in.
type NetworkPolicies map[string][]netip.Prefix

// ParseNetworkPolicies reads policies written as
// "ref=cidr|cidr,ref2=cidr", for example "lab=10.1.0.0/16|127.0.0.1/32".
// A bare address means that one address.
func ParseNetworkPolicies(s string) (NetworkPolicies, error) {
	out := NetworkPolicies{}
	for _, entry := range strings.Split(s, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		ref, nets, ok := strings.Cut(entry, "=")
		ref = strings.TrimSpace(ref)
		if !ok || ref == "" {
			return nil, fmt.Errorf("network policy %q must be ref=cidr|cidr", entry)
		}
		if _, dup := out[ref]; dup {
			return nil, fmt.Errorf("network policy %q is given twice", ref)
		}
		var prefixes []netip.Prefix
		for _, n := range strings.Split(nets, "|") {
			n = strings.TrimSpace(n)
			if n == "" {
				continue
			}
			p, err := netip.ParsePrefix(n)
			if err != nil {
				a, aerr := netip.ParseAddr(n)
				if aerr != nil {
					return nil, fmt.Errorf("network policy %q: %q is not a CIDR or IP address", ref, n)
				}
				p = netip.PrefixFrom(a, a.BitLen())
			}
			prefixes = append(prefixes, p.Masked())
		}
		if len(prefixes) == 0 {
			return nil, fmt.Errorf("network policy %q lists no networks", ref)
		}
		out[ref] = prefixes
	}
	return out, nil
}

// allows reports whether a client address is inside one of the networks.
func allows(networks []netip.Prefix, addr net.Addr) bool {
	var ap netip.AddrPort
	switch a := addr.(type) {
	case *net.TCPAddr:
		ap = a.AddrPort()
	case *net.UDPAddr:
		ap = a.AddrPort()
	default:
		return false
	}
	ip := ap.Addr().Unmap()
	for _, p := range networks {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// CertDir returns a certificate source reading <host>.crt and <host>.key
// from dir, or nil when dir is empty.
func CertDir(dir string) func(host string) (*tls.Certificate, error) {
	if dir == "" {
		return nil
	}
	return func(host string) (*tls.Certificate, error) {
		// Hosts are validated lowercase names: no separators.
		if strings.ContainsAny(host, `/\`) || strings.Contains(host, "..") {
			return nil, fmt.Errorf("bad host %q", host)
		}
		c, err := tls.LoadX509KeyPair(filepath.Join(dir, host+".crt"), filepath.Join(dir, host+".key"))
		if err != nil {
			return nil, err
		}
		return &c, nil
	}
}
