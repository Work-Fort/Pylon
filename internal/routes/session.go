// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// A session for a service endpoint ends after serviceIdle without use, and
// maxServiceSession after its launch whatever its use. Sessions for static
// bundles only have the lifetime of TicketConfig.
const (
	serviceIdle       = time.Hour
	maxServiceSession = 12 * time.Hour

	// useSaveInterval is how often the use of one session is stored at most.
	useSaveInterval = time.Minute
	// recheckInterval is how often an open request to a service checks that its
	// session and its user's access last.
	recheckInterval = 5 * time.Second
	useSaveTimeout  = 10 * time.Second
)

// isService reports whether r leads to a service endpoint.
func isService(r *pylonv1.Route) bool { return r.GetUpstream().GetServiceEndpoint() != nil }

// lifetime is how long a new session for r may last.
func (t *Tickets) lifetime(r *pylonv1.Route) time.Duration {
	if isService(r) {
		return min(t.cfg.SessionTTL, maxServiceSession)
	}
	return t.cfg.SessionTTL
}

// sessionUse is when a session was last used, and the last use that is stored.
type sessionUse struct{ used, saved time.Time }

// sessionUses knows the last use of the sessions for services more exactly than
// the store, which is told once per useSaveInterval.
type sessionUses struct {
	store domain.RouteTicketStore
	now   func() time.Time

	mu     sync.Mutex
	byHash map[string]*sessionUse
	pruned time.Time
}

func newSessionUses(store domain.RouteTicketStore, now func() time.Time) *sessionUses {
	return &sessionUses{store: store, now: now, byHash: map[string]*sessionUse{}}
}

// get returns the use of s, taking in what is stored: another Pylon with the
// same database may have seen a later one. The caller holds mu.
func (u *sessionUses) get(s domain.RouteSession) *sessionUse {
	e := u.byHash[s.Hash]
	if e == nil {
		e = &sessionUse{}
		u.byHash[s.Hash] = e
	}
	if s.UsedAt.After(e.saved) {
		e.saved = s.UsedAt
	}
	if e.saved.After(e.used) {
		e.used = e.saved
	}
	return e
}

// idle reports whether s has ended because nobody used it.
func (u *sessionUses) idle(s domain.RouteSession) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	now := u.now()
	if now.Sub(u.pruned) >= serviceIdle {
		for hash, e := range u.byHash {
			if now.Sub(e.used) >= serviceIdle {
				delete(u.byHash, hash)
			}
		}
		u.pruned = now
	}
	return now.Sub(u.get(s).used) >= serviceIdle
}

// use counts a use of s now. It doesn't bring back a session that has ended.
func (u *sessionUses) use(s domain.RouteSession) {
	u.mu.Lock()
	now, e := u.now(), u.get(s)
	if now.Sub(e.used) >= serviceIdle || !now.After(e.used) {
		u.mu.Unlock()
		return
	}
	e.used = now
	before := e.saved
	save := now.Sub(before) >= useSaveInterval
	if save {
		e.saved = now
	}
	u.mu.Unlock()
	if !save {
		return
	}
	// The use counts even if its request ends right now.
	ctx, cancel := context.WithTimeout(context.Background(), useSaveTimeout)
	defer cancel()
	if err := u.store.UseRouteSession(ctx, s.Hash, now); err != nil {
		log.Error("store the use of an app session", "route", s.RouteID, "err", err)
		u.mu.Lock()
		if e.saved.Equal(now) {
			e.saved = before // the next use tries again
		}
		u.mu.Unlock()
	}
}

// findSession returns the live session with this token for r on host, or
// domain.ErrNotFound. Finding it is no use of it.
func (t *Tickets) findSession(ctx context.Context, token string, r *pylonv1.Route, host string) (domain.RouteSession, error) {
	s, err := t.cfg.Store.GetRouteSession(ctx, hashToken(token), r.GetId(), host, t.cfg.Now())
	if err != nil {
		return domain.RouteSession{}, err
	}
	// A session from when the route still led to a static bundle has another
	// lifetime, so it doesn't carry over to a service.
	if isService(r) && (s.State.Digest != "" || t.uses.idle(s)) {
		return domain.RouteSession{}, domain.ErrNotFound
	}
	return s, nil
}

// serveService passes a request of the session s on to a service, for as long
// as the session and its user's access last.
func (t *Tickets) serveService(w http.ResponseWriter, req *http.Request, r *pylonv1.Route, host string, s domain.RouteSession, next http.Handler) {
	req, done := t.watch(w, req, r, host, s)
	defer done()
	if strings.EqualFold(req.Header.Get("Upgrade"), "websocket") {
		w = &webSocketWriter{ResponseWriter: w, message: func() { t.uses.use(s) }}
	}
	next.ServeHTTP(w, withoutSessionCookie(req))
}

// watch ends the request, also after an upgrade, soon after its session has
// ended or its user has lost access. The caller calls done when the request has
// been served.
func (t *Tickets) watch(w http.ResponseWriter, req *http.Request, r *pylonv1.Route, host string, s domain.RouteSession) (out *http.Request, done func()) {
	ctx, cancel := context.WithCancel(req.Context())
	token, _ := sessionToken(req) // s was found by it
	var (
		mu     sync.Mutex // keeps the connection from serving the next request
		served bool
		timer  *time.Timer
	)
	mu.Lock()
	defer mu.Unlock()
	timer = time.AfterFunc(t.recheck, func() {
		lasts := t.lasts(ctx, token, r, host, s.User)
		mu.Lock()
		defer mu.Unlock()
		switch {
		case served:
		case lasts:
			timer.Reset(t.recheck)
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

// lasts reports whether user may still use r with this session. It says no when
// that can't be found out.
func (t *Tickets) lasts(ctx context.Context, token string, r *pylonv1.Route, host, user string) bool {
	if !isMember(t.projects, user, r) {
		return false
	}
	_, err := t.findSession(ctx, token, r, host)
	if err != nil && !errors.Is(err, domain.ErrNotFound) && ctx.Err() == nil {
		log.Error("read app session", "route", r.GetId(), "err", err)
	}
	return err == nil
}

// webSocketWriter calls message whenever the browser sends part of a text or
// binary message after the upgrade.
type webSocketWriter struct {
	http.ResponseWriter
	message func()
}

// Unwrap lets http.ResponseController reach the connection.
func (w *webSocketWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// Hijack implements http.Hijacker.
func (w *webSocketWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err != nil {
		return nil, nil, err
	}
	return &webSocketConn{Conn: conn, message: w.message}, rw, nil
}

// webSocketConn is the browser's side of a WebSocket.
type webSocketConn struct {
	net.Conn
	frames  frameReader
	message func()
}

func (c *webSocketConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if c.frames.read(p[:n]) {
		c.message()
	}
	return n, err
}

// CloseWrite keeps the half-close of the connection.
func (c *webSocketConn) CloseWrite() error {
	if cw, ok := c.Conn.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return c.Close()
}

// frameReader follows the frames of a WebSocket (RFC 6455, section 5.2) to tell
// messages from pings, pongs and closing.
type frameReader struct {
	header  [14]byte
	have    int    // bytes of header read
	payload uint64 // left of the current frame
	data    bool   // the current frame is part of a message
}

// read takes the next bytes and reports whether any belong to a message.
func (f *frameReader) read(p []byte) (message bool) {
	for len(p) > 0 {
		if f.payload > 0 {
			n := min(f.payload, uint64(len(p)))
			f.payload -= n
			p = p[n:]
			message = message || f.data
			continue
		}
		f.header[f.have] = p[0]
		f.have++
		p = p[1:]
		if f.have < 2 || f.have < f.headerSize() {
			continue
		}
		// Opcodes: 0 continues a message, 1 is text and 2 is binary.
		f.data = f.header[0]&0x0f <= 2
		f.payload = f.payloadSize()
		f.have = 0
		message = message || f.data
	}
	return message
}

// headerSize needs the first two bytes.
func (f *frameReader) headerSize() int {
	size := 2
	switch f.header[1] & 0x7f {
	case 126:
		size += 2
	case 127:
		size += 8
	}
	if f.header[1]&0x80 != 0 {
		size += 4 // the mask
	}
	return size
}

func (f *frameReader) payloadSize() uint64 {
	n := uint64(f.header[1] & 0x7f)
	switch n {
	case 126:
		return uint64(binary.BigEndian.Uint16(f.header[2:]))
	case 127:
		return binary.BigEndian.Uint64(f.header[2:])
	}
	return n
}
