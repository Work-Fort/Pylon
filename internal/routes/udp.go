// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/charmbracelet/log"
)

const (
	// udpIdle is how long a UDP flow lives without a datagram either way.
	udpIdle = 60 * time.Second
	// maxUDPFlows bounds the flows one listener keeps; datagrams from new
	// clients beyond it are dropped until flows expire.
	maxUDPFlows = 4096
	maxDatagram = 64 * 1024
)

// udpListener is one bound UDP address and port serving one udp route.
// Each client address gets its own flow: its own upstream socket, so the
// upstream's replies go back to that client only.
type udpListener struct {
	pc       *net.UDPConn
	idle     time.Duration
	stopping atomic.Bool
	routes   atomic.Pointer[[]*running]

	mu    sync.Mutex
	flows map[netip.AddrPort]*udpFlow
}

func newUDPListener(pc *net.UDPConn, idle time.Duration) *udpListener {
	return &udpListener{pc: pc, idle: idle, flows: map[netip.AddrPort]*udpFlow{}}
}

func (l *udpListener) start() { go l.serve() }

func (l *udpListener) update(runs []*running) { l.routes.Store(&runs) }

func (l *udpListener) stop() {
	l.stopping.Store(true)
	l.routes.Store(&[]*running{})
	l.pc.Close() //nolint:errcheck // best effort
	l.mu.Lock()
	flows := l.flows
	l.flows = map[netip.AddrPort]*udpFlow{}
	l.mu.Unlock()
	for _, f := range flows {
		f.Close() //nolint:errcheck // best effort
	}
}

func (l *udpListener) drain(context.Context) {}

func (l *udpListener) serve() {
	buf := make([]byte, maxDatagram)
	for {
		n, from, err := l.pc.ReadFromUDPAddrPort(buf)
		if err != nil {
			if l.stopping.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		table := *l.routes.Load()
		if len(table) == 0 {
			continue
		}
		run := table[0]
		// Every datagram passes the policy; denied ones never open a flow.
		if !run.conns.allows(net.UDPAddrFromAddrPort(from)) || run.target.unavailable {
			continue
		}
		f := l.flow(run, from)
		if f == nil {
			continue
		}
		f.touch()
		if _, err := f.up.Write(buf[:n]); err != nil {
			log.Debug("udp upstream write failed", "route", run.target.route.GetId(), "err", err)
		}
	}
}

// flow returns the client's flow on run, opening it if needed.
func (l *udpListener) flow(run *running, client netip.AddrPort) *udpFlow {
	l.mu.Lock()
	defer l.mu.Unlock()
	if f, ok := l.flows[client]; ok {
		if f.run == run && !f.closed.Load() {
			return f
		}
		delete(l.flows, client)
		go f.Close() //nolint:errcheck // route changed
	}
	if len(l.flows) >= maxUDPFlows {
		return nil
	}
	raddr, err := net.ResolveUDPAddr("udp", run.target.endpoint.Host)
	if err != nil {
		return nil
	}
	up, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		log.Warn("route upstream unreachable", "route", run.target.route.GetId(), "err", err)
		return nil
	}
	f := &udpFlow{l: l, run: run, client: client, up: up}
	if !run.conns.add(f, net.UDPAddrFromAddrPort(client)) {
		up.Close() //nolint:errcheck // retired or denied
		return nil
	}
	l.flows[client] = f
	f.touch()
	go f.replies()
	return f
}

type udpFlow struct {
	l      *udpListener
	run    *running
	client netip.AddrPort
	up     *net.UDPConn
	last   atomic.Int64 // unix nanos of the last datagram either way
	closed atomic.Bool
}

func (f *udpFlow) touch() { f.last.Store(time.Now().UnixNano()) }

// replies sends the upstream's datagrams to this flow's client until the
// flow is idle for l.idle or closed.
func (f *udpFlow) replies() {
	defer f.Close() //nolint:errcheck // ends the flow
	buf := make([]byte, maxDatagram)
	for {
		f.up.SetReadDeadline(time.Unix(0, f.last.Load()).Add(f.l.idle)) //nolint:errcheck // best effort
		n, err := f.up.Read(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() && time.Since(time.Unix(0, f.last.Load())) < f.l.idle {
				continue // the client sent meanwhile
			}
			return
		}
		f.touch()
		f.l.pc.WriteToUDPAddrPort(buf[:n], f.client) //nolint:errcheck // best effort
	}
}

// Close ends the flow and forgets it.
func (f *udpFlow) Close() error {
	if f.closed.Swap(true) {
		return nil
	}
	f.l.mu.Lock()
	if f.l.flows[f.client] == f {
		delete(f.l.flows, f.client)
	}
	f.l.mu.Unlock()
	f.run.conns.remove(f)
	return f.up.Close()
}
