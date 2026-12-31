// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"sync"
	"time"
)

// live tracks the open requests and upgraded connections of one route, so
// they can be closed when the route stops being served.
type live struct {
	mu      sync.Mutex
	retired bool
	open    map[*openConn]struct{}
	idle    chan struct{} // closed once retired with nothing open
}

func newLive() *live {
	return &live{open: map[*openConn]struct{}{}, idle: make(chan struct{})}
}

// openConn is one request in progress. It is the ResponseWriter the route's
// handler gets, to notice when the connection is upgraded.
type openConn struct {
	http.ResponseWriter
	live     *live
	cancel   context.CancelFunc
	upgraded bool // guarded by live.mu
}

// Unwrap lets http.ResponseController reach the connection.
func (c *openConn) Unwrap() http.ResponseWriter { return c.ResponseWriter }

// Hijack implements http.Hijacker. It refuses on a retired route.
func (c *openConn) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	c.live.mu.Lock()
	defer c.live.mu.Unlock()
	if c.live.retired {
		return nil, nil, http.ErrServerClosed
	}
	conn, rw, err := http.NewResponseController(c.ResponseWriter).Hijack()
	c.upgraded = err == nil
	return conn, rw, err
}

// kill ends the request: the upstream side through the context, and the
// client side by failing its blocked reads and writes. live.mu must be held,
// which also keeps the connection from being reused for another request.
func (c *openConn) kill() {
	endRequest(c.ResponseWriter, c.cancel)
}

// endRequest is kill for the request that w answers. The caller keeps the
// connection from being reused meanwhile.
func endRequest(w http.ResponseWriter, cancel context.CancelFunc) {
	cancel()
	rc := http.NewResponseController(w)
	past := time.Unix(1, 0)
	rc.SetReadDeadline(past)  //nolint:errcheck // best effort
	rc.SetWriteDeadline(past) //nolint:errcheck // best effort
}

// watchRequest ends the request that w answers, also after an upgrade, once
// lasts says no. It asks every interval. The caller calls done when the request
// has been served; after that the connection is left alone.
func watchRequest(w http.ResponseWriter, req *http.Request, interval time.Duration, lasts func(context.Context) bool) (out *http.Request, done func()) {
	ctx, cancel := context.WithCancel(req.Context())
	var (
		mu     sync.Mutex // keeps the connection from serving the next request
		served bool
		timer  *time.Timer
	)
	mu.Lock()
	defer mu.Unlock()
	timer = time.AfterFunc(interval, func() {
		ok := lasts(ctx)
		mu.Lock()
		defer mu.Unlock()
		switch {
		case served:
		case ok:
			timer.Reset(interval)
		default:
			endRequest(w, cancel)
		}
	})
	return req.WithContext(ctx), func() {
		mu.Lock()
		defer mu.Unlock()
		served = true
		timer.Stop()
		cancel()
	}
}

// serve runs next while tracking the request. A retired route answers 404,
// like any request no route matches.
func (l *live) serve(next http.Handler, w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	c := &openConn{ResponseWriter: w, live: l, cancel: cancel}
	l.mu.Lock()
	if l.retired {
		l.mu.Unlock()
		http.NotFound(w, r)
		return
	}
	l.open[c] = struct{}{}
	l.mu.Unlock()
	defer func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		delete(l.open, c)
		if l.retired && len(l.open) == 0 {
			close(l.idle)
		}
	}()
	next.ServeHTTP(c, r.WithContext(ctx))
}

// retire refuses new requests and closes upgraded connections at once. It
// doesn't wait; drain does.
func (l *live) retire() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.retired {
		return
	}
	l.retired = true
	for c := range l.open {
		if c.upgraded {
			c.kill()
		}
	}
	if len(l.open) == 0 {
		close(l.idle)
	}
}

// end refuses new requests and closes all open ones at once.
func (l *live) end() {
	l.retire()
	l.mu.Lock()
	defer l.mu.Unlock()
	for c := range l.open {
		c.kill()
	}
}

// drain waits for a retired route's requests to finish and closes what is
// still open when ctx ends.
func (l *live) drain(ctx context.Context) {
	select {
	case <-l.idle:
		return
	case <-ctx.Done():
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for c := range l.open {
		c.kill()
	}
}
