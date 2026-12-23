// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"io"
	"sync"
)

// connSet tracks the open connections or flows of one raw socket route, so
// they close when the route stops being served.
type connSet struct {
	mu      sync.Mutex
	retired bool
	open    map[io.Closer]struct{}
}

func newConnSet() *connSet { return &connSet{open: map[io.Closer]struct{}{}} }

// add tracks c. It returns false, and c must be closed, on a retired route.
func (s *connSet) add(c io.Closer) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.retired {
		return false
	}
	s.open[c] = struct{}{}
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
	s.retired, s.open = true, map[io.Closer]struct{}{}
	s.mu.Unlock()
	for c := range open {
		c.Close() //nolint:errcheck // best effort
	}
}
