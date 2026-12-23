// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"io"
	"net"
	"net/netip"
	"sync"
)

// connSet tracks the open connections or flows of one raw socket route, so
// they close when the route stops being served or its network policy no
// longer allows their client.
type connSet struct {
	mu       sync.Mutex
	retired  bool
	networks []netip.Prefix
	open     map[io.Closer]net.Addr // the client's address
}

func newConnSet(networks []netip.Prefix) *connSet {
	return &connSet{networks: networks, open: map[io.Closer]net.Addr{}}
}

// allows reports whether the route's network policy lets client in.
func (s *connSet) allows(client net.Addr) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return allows(s.networks, client)
}

// setNetworks replaces the allowed networks and closes what they don't allow.
func (s *connSet) setNetworks(networks []netip.Prefix) {
	var denied []io.Closer
	s.mu.Lock()
	s.networks = networks
	for c, client := range s.open {
		if !allows(networks, client) {
			denied = append(denied, c)
			delete(s.open, c)
		}
	}
	s.mu.Unlock()
	for _, c := range denied {
		c.Close() //nolint:errcheck // best effort
	}
}

// add tracks c, opened for client. It returns false, and c must be closed, on
// a retired route or when the policy doesn't allow client (any more).
func (s *connSet) add(c io.Closer, client net.Addr) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.retired || !allows(s.networks, client) {
		return false
	}
	s.open[c] = client
	return true
}

func (s *connSet) remove(c io.Closer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.open, c)
}

// retire closes everything open and refuses new connections.
func (s *connSet) retire() {
	s.mu.Lock()
	open := s.open
	s.retired, s.open = true, map[io.Closer]net.Addr{}
	s.mu.Unlock()
	for c := range open {
		c.Close() //nolint:errcheck // best effort
	}
}
