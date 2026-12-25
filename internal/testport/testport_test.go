// SPDX-License-Identifier: Apache-2.0
package testport

import (
	"net"
	"strconv"
	"testing"
)

func TestPortRange(t *testing.T) {
	for content, want := range map[string][2]int{
		"32768\t60999\n": {20768, 32768},
		"10240 65535":    {1024, 10240},
		"1024 65535":     {fallbackLow, fallbackHigh},
		"":               {fallbackLow, fallbackHigh},
		"none":           {fallbackLow, fallbackHigh},
	} {
		if low, high := portRange(content); low != want[0] || high != want[1] {
			t.Errorf("portRange(%q) = %d, %d, want %v", content, low, high, want)
		}
	}
}

func TestPickSkipsTakenPorts(t *testing.T) {
	tcp, udp, free := Free(t), Free(t), Free(t)
	ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(tcp))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	pc, err := net.ListenPacket("udp", "127.0.0.1:"+strconv.Itoa(udp))
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	for _, port := range []int{tcp, udp} {
		p := &picker{low: port, high: port + 1, next: port}
		if got, err := p.pick(); err == nil {
			t.Errorf("picked %d, which is taken", got)
		}
	}
	p := &picker{low: free, high: free + 1, next: free}
	if got, err := p.pick(); err != nil || got != free {
		t.Errorf("pick = %d, %v, want %d", got, err, free)
	}
	if got, err := p.pick(); err == nil {
		t.Errorf("picked %d twice", got)
	}
}

func TestPickWrapsAround(t *testing.T) {
	const low, size = 20100, 50
	p := &picker{low: low, high: low + size, next: low + size - 1}
	seen := map[int]bool{}
	for {
		port, err := p.pick()
		if err != nil {
			break
		}
		if port < low || port >= low+size || seen[port] {
			t.Fatalf("picked %d, after %v", port, seen)
		}
		seen[port] = true
	}
	if len(seen) < 2 || p.used != size {
		t.Errorf("picked %d ports and tried %d, want all %d tried", len(seen), p.used, size)
	}
}
