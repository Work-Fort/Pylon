// SPDX-License-Identifier: Apache-2.0

// Package testport picks ports for tests that have to know a port before
// something listens on it.
//
// A port from a ":0" listener that was closed again is in the range the kernel
// gives to outgoing connections and other ":0" listeners, so any of them can
// take it first. The ports from here are outside that range.
package testport

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"strconv"
	"sync"
	"testing"
)

const (
	rangeFile = "/proc/sys/net/ipv4/ip_local_port_range"

	fallbackLow, fallbackHigh = 20000, 30000 // high is exclusive

	unprivileged = 1024
	maxPorts     = 12000 // how far below the ephemeral range ports go
	minPorts     = 1000  // with less room than this, the fallback is better
)

var ports = sync.OnceValue(func() *picker {
	content, _ := os.ReadFile(rangeFile) // not on every system
	low, high := portRange(string(content))
	// Tests of other packages run in parallel processes, so each process
	// starts somewhere else.
	return &picker{low: low, high: high, next: low + rand.IntN(high-low)}
})

// Free returns a port that is free for TCP and UDP on every address. It never
// returns the same port twice in one process.
func Free(t testing.TB) int {
	t.Helper()
	port, err := Pick()
	if err != nil {
		t.Fatal(err)
	}
	return port
}

// Pick is Free for callers without a test.
func Pick() (int, error) { return ports().pick() }

// portRange returns the ports to pick from, high excluded, for the content of
// rangeFile.
func portRange(content string) (low, high int) {
	var first, last int
	if _, err := fmt.Sscan(content, &first, &last); err != nil || first-unprivileged < minPorts {
		return fallbackLow, fallbackHigh
	}
	return max(unprivileged, first-maxPorts), first
}

// picker goes through its range once.
type picker struct {
	low, high int // high is exclusive

	mu   sync.Mutex
	next int
	used int
}

func (p *picker) pick() (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for p.used < p.high-p.low {
		port := p.next
		p.used++
		if p.next++; p.next == p.high {
			p.next = p.low
		}
		if isFree(port) {
			return port, nil
		}
	}
	return 0, errors.New("testport: no free port left from " + strconv.Itoa(p.low) + " to " + strconv.Itoa(p.high-1))
}

func isFree(port int) bool {
	addr := ":" + strconv.Itoa(port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return false
	}
	defer ln.Close()
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return false
	}
	pc.Close()
	return true
}
