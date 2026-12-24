// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/charmbracelet/log"
)

const (
	// helloTimeout bounds how long a tls client may take to send its
	// ClientHello, or to finish a terminated handshake.
	helloTimeout = 10 * time.Second
	// dialTimeout bounds connecting to an upstream.
	dialTimeout = 10 * time.Second
)

// streamListener is one bound TCP address and port serving a raw tcp route,
// or tls routes told apart by SNI.
type streamListener struct {
	ln       net.Listener
	stopping atomic.Bool
	routes   atomic.Pointer[[]*running]
}

func (l *streamListener) start() { go l.serve() }

func (l *streamListener) update(runs []*running) { l.routes.Store(&runs) }

// stop frees the port. The routes' own connections close when the routes
// are retired.
func (l *streamListener) stop() {
	l.stopping.Store(true)
	l.routes.Store(&[]*running{})
	l.ln.Close() //nolint:errcheck // best effort
}

func (l *streamListener) drain(context.Context) {}

func (l *streamListener) serve() {
	for {
		c, err := l.ln.Accept()
		if err != nil {
			if l.stopping.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			log.Warn("route accept failed", "addr", l.ln.Addr(), "err", err)
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go l.handle(c)
	}
}

// handle picks the route, checks the network policy and only then dials the
// upstream. Refused connections are closed without reaching any backend.
func (l *streamListener) handle(c net.Conn) {
	table := *l.routes.Load()
	if len(table) == 0 {
		c.Close() //nolint:errcheck // nothing serves here
		return
	}
	var (
		run    *running
		client = c
	)
	if table[0].target.route.GetListener().GetProtocol() == pylonv1.RouteProtocol_ROUTE_PROTOCOL_TCP {
		run = table[0]
		if !run.conns.allows(c.RemoteAddr()) {
			c.Close() //nolint:errcheck // denied
			return
		}
		if run.target.unavailable {
			c.Close() //nolint:errcheck // nothing to reach
			return
		}
	} else {
		c.SetReadDeadline(time.Now().Add(helloTimeout)) //nolint:errcheck // best effort
		sni, hello, err := peekSNI(c)
		if err != nil {
			c.Close() //nolint:errcheck // not a tls client
			return
		}
		// SNI only selects the route; the policy decides who gets in.
		for _, r := range table {
			if r.target.route.GetListener().GetMatch().GetHost() == sni {
				run = r
				break
			}
		}
		if run == nil || !run.conns.allows(c.RemoteAddr()) || run.target.unavailable {
			c.Close() //nolint:errcheck // no route, denied or nothing to reach
			return
		}
		client = &prefixConn{Conn: c, r: io.MultiReader(bytes.NewReader(hello), c)}
		if run.target.route.GetListener().GetTlsMode() == pylonv1.TlsMode_TLS_MODE_TERMINATE {
			tc := tls.Server(client, &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: run.target.cert.get})
			if err := tc.Handshake(); err != nil {
				c.Close() //nolint:errcheck // handshake failed
				return
			}
			client = tc
		}
		c.SetReadDeadline(time.Time{}) //nolint:errcheck // best effort
	}

	if !run.conns.add(client, c.RemoteAddr()) {
		client.Close() //nolint:errcheck // retired or denied
		return
	}
	defer run.conns.remove(client)
	up, err := dialUpstream(run.target)
	if err != nil {
		log.Warn("route upstream unreachable", "route", run.target.route.GetId(), "err", err)
		client.Close() //nolint:errcheck // nowhere to send it
		return
	}
	if !run.conns.add(up, c.RemoteAddr()) {
		up.Close()     //nolint:errcheck // retired or denied
		client.Close() //nolint:errcheck // retired or denied
		return
	}
	defer run.conns.remove(up)
	pipe(client, up)
}

// dialUpstream connects to a stream route's endpoint. Pylon speaks tls to
// it only when the endpoint asks for tls and Pylon doesn't pass the
// client's own tls stream through.
func dialUpstream(t target) (net.Conn, error) {
	d := &net.Dialer{Timeout: dialTimeout}
	l := t.route.GetListener()
	passthrough := l.GetProtocol() == pylonv1.RouteProtocol_ROUTE_PROTOCOL_TLS && l.GetTlsMode() == pylonv1.TlsMode_TLS_MODE_PASSTHROUGH
	// Only an explicit tls endpoint protocol or a tls:// endpoint: a
	// terminate route forwards the plain stream otherwise.
	upTLS := t.route.GetUpstream().GetServiceEndpoint().GetProtocol() == pylonv1.RouteProtocol_ROUTE_PROTOCOL_TLS ||
		t.endpoint.Scheme == "tls"
	if upTLS && !passthrough {
		return tls.DialWithDialer(d, "tcp", t.endpoint.Host, &tls.Config{MinVersion: tls.VersionTLS12, ServerName: t.endpoint.Hostname()})
	}
	return d.Dial("tcp", t.endpoint.Host)
}

type closeWriter interface{ CloseWrite() error }

// pipe copies both ways. When one side ends its writes, the other side's
// write half is closed and the other direction keeps flowing (half-close).
// Both close once both directions are done.
func pipe(a, b net.Conn) {
	var wg sync.WaitGroup
	half := func(dst, src net.Conn) {
		defer wg.Done()
		io.Copy(dst, src) //nolint:errcheck // ends on close or error
		if cw, ok := dst.(closeWriter); ok {
			cw.CloseWrite() //nolint:errcheck // best effort
		} else {
			dst.Close() //nolint:errcheck // no half-close here
		}
	}
	wg.Add(2)
	go half(a, b)
	go half(b, a)
	wg.Wait()
	a.Close() //nolint:errcheck // done
	b.Close() //nolint:errcheck // done
}

// prefixConn replays bytes already read from the connection.
type prefixConn struct {
	net.Conn
	r io.Reader
}

func (c *prefixConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func (c *prefixConn) CloseWrite() error {
	if cw, ok := c.Conn.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return c.Conn.Close()
}

var errPeeked = errors.New("peeked")

// peekSNI reads the client's ClientHello and returns its lowercased SNI
// name and the bytes read, which must be replayed.
func peekSNI(c net.Conn) (string, []byte, error) {
	var buf bytes.Buffer
	var sni string
	seen := false
	err := tls.Server(readOnlyConn{Conn: c, r: io.TeeReader(c, &buf)}, &tls.Config{
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			sni, seen = strings.TrimSuffix(strings.ToLower(h.ServerName), "."), true
			return nil, errPeeked
		},
	}).Handshake()
	if !seen {
		return "", nil, err
	}
	return sni, buf.Bytes(), nil
}

// readOnlyConn lets crypto/tls read a ClientHello without writing back.
type readOnlyConn struct {
	net.Conn
	r io.Reader
}

func (c readOnlyConn) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c readOnlyConn) Write(p []byte) (int, error) { return 0, io.ErrClosedPipe }
func (c readOnlyConn) Close() error                { return nil }
