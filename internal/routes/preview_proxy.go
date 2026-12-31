// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"cmp"
	"context"
	"crypto/subtle"
	"embed"
	"errors"
	"html"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"strings"
	"time"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/Work-Fort/Proto/wire"
	"github.com/charmbracelet/log"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/Work-Fort/Pylon/internal/domain"
)

const (
	// previewPrefix is reserved on every preview's host, like launchPrefix.
	previewPrefix = "/.well-known/workfort/preview-launch/"

	// previewCookie holds the token of a preview. On a single computer, which has
	// no https, browsers refuse the __Host- prefix.
	previewCookie      = "__Host-pylon-preview"
	localPreviewCookie = "pylon-preview"

	privateNoStore = "private, no-store"
)

//go:embed preview
var previewFiles embed.FS

var previewAssets = map[string]pageAsset{
	"launch.js":  {previewFiles, "preview/launch.js", "text/javascript; charset=utf-8"},
	"launch.css": {launchFiles, "launch/launch.css", "text/css; charset=utf-8"},
}

// previewLaunchPolicy is the policy of the launch page. Only parent may frame it.
func previewLaunchPolicy(parent string) string {
	return "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; " +
		"base-uri 'none'; form-action 'none'; frame-ancestors " + parent
}

// previewPolicy is the policy of what a preview shows. Development servers need
// inline scripts and eval, and a WebSocket to their own origin. Only parent may
// frame it.
func (p *Previews) previewPolicy(host, parent string) string {
	socket := map[string]string{"http": "ws", "https": "wss"}[p.scheme()] + "://" + p.authority(host)
	return "default-src 'self' blob: data:; script-src 'self' 'unsafe-inline' 'unsafe-eval' blob:; " +
		"style-src 'self' 'unsafe-inline'; connect-src 'self' " + socket + "; worker-src 'self' blob:; object-src 'none'; " +
		"base-uri 'self'; form-action 'self'; frame-ancestors " + parent
}

// Relay passes a request of caller on to the target of the preview id, at path,
// an escaped URL path. Only the viewer who created the preview may use it.
func (p *Previews) Relay(w http.ResponseWriter, r *http.Request, id, path string, caller domain.Claims) {
	w.Header().Set("Cache-Control", privateNoStore)
	// The answer is code that Pylon doesn't trust. A browser must not run it as a
	// page of Pylon's own origin.
	if r.Header.Get("Sec-Fetch-Mode") == "navigate" || len(r.Header.Values("Service-Worker")) > 0 {
		writeAppError(w, http.StatusForbidden, "invalid_request", "A browser can't open a preview here.")
		return
	}
	at := *r.URL
	if err := setPath(&at, path); err != nil || !cleanPath(&http.Request{URL: &at}) {
		writeAppError(w, http.StatusBadRequest, "invalid_request", "The path is not valid.")
		return
	}
	p.track(w, r, id, func(w http.ResponseWriter, r *http.Request) {
		s, target, ok := p.session(w, r, id)
		if !ok {
			return
		}
		if !isViewer(s, caller) || !p.sawRecently(r.Context(), s) {
			writeNoPreviewAccess(w)
			return
		}
		p.forward(w, r, s, target, &at, func(domain.PreviewSession) bool {
			return caller.ExpiresAt.IsZero() || p.cfg.Now().Before(caller.ExpiresAt)
		})
	})
}

// setPath replaces the path of u with an escaped one.
func setPath(u *url.URL, escaped string) error {
	plain, err := url.PathUnescape(escaped)
	u.Path, u.RawPath = plain, escaped
	return err
}

// ServeOrigins serves the hosts of previews, and passes other requests to next.
// It is for a listener behind the proxy that ends TLS for the app domain.
func (p *Previews) ServeOrigins(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !p.serveOrigin(w, r) {
			next.ServeHTTP(w, r)
		}
	})
}

// serveOrigin serves r if it is for the host of a preview, and otherwise reports
// false.
func (p *Previews) serveOrigin(rw http.ResponseWriter, r *http.Request) bool {
	id, host, ok := p.previewAt(r.Host)
	if !ok {
		return false
	}
	w := &originWriter{ResponseWriter: rw, policy: previewLaunchPolicy("'none'"), cache: privateNoStore, opener: "same-origin"}
	switch {
	case !cleanPath(r):
		http.NotFound(w, r)
	case len(r.Header.Values("Service-Worker")) > 0:
		// It would outlive the preview.
		writeAppError(w, http.StatusForbidden, "invalid_request", "Service workers aren't allowed here.")
	case !safeRequest(r) && !p.tickets.sameOrigin(r), !fromPreview(r):
		writeAppError(w, http.StatusForbidden, "invalid_request", "The request came from another origin.")
	default:
		p.track(w, r, id, func(ow http.ResponseWriter, r *http.Request) { p.serveHost(ow, w, r, id, host) })
	}
	return true
}

// fromPreview reports whether a request comes from a page of the preview itself
// or the user, or opens the preview in a frame or, at its launch page, in a tab.
// Another site can't open the content in a tab: that needs the launch page. All
// previews are one site and share the browser's cookies for the page that shows
// them, so another preview, which is same-site, could otherwise read or open this
// one. Browsers that don't say where a request comes from pass.
func fromPreview(r *http.Request) bool {
	// A repeated header matches none of the values.
	fetch := func(name string) string { return strings.Join(r.Header.Values("Sec-Fetch-"+name), ",") }
	navigate, dest := fetch("Mode") == "navigate", fetch("Dest")
	if navigate && dest != "iframe" && dest != "document" {
		return false
	}
	switch fetch("Site") {
	case "", "same-origin", "none":
		return true
	case "cross-site":
		return navigate && (dest == "iframe" || atPreviewLaunch(r))
	}
	return false
}

// atPreviewLaunch reports whether r is for previewPrefix or what is below it.
func atPreviewLaunch(r *http.Request) bool {
	at := path.Clean(r.URL.Path)
	return at+"/" == previewPrefix || strings.HasPrefix(at, previewPrefix)
}

// serveHost answers a request for the host of the preview id through w, which
// leads to origin.
func (p *Previews) serveHost(w http.ResponseWriter, origin *originWriter, r *http.Request, id, host string) {
	s, target, ok := p.session(w, r, id)
	if !ok {
		return
	}
	if s.Host != host || s.ParentOrigin == "" {
		writeNoPreview(w)
		return
	}
	origin.policy = previewLaunchPolicy(s.ParentOrigin)
	if atPreviewLaunch(r) {
		p.serveLaunch(w, r, s)
		return
	}
	if !p.checkCookie(w, r, s) {
		return
	}
	if !p.sawRecently(r.Context(), s) {
		writeNoPreviewAccess(w)
		return
	}
	origin.policy = p.previewPolicy(host, s.ParentOrigin)
	at := *r.URL
	cookie := s.CookieHash
	p.forward(w, r, s, target, &at, func(now domain.PreviewSession) bool { return now.CookieHash == cookie })
}

// serveLaunch serves what is below previewPrefix.
func (p *Previews) serveLaunch(w http.ResponseWriter, r *http.Request, s domain.PreviewSession) {
	name, ok := strings.CutPrefix(r.URL.Path, previewPrefix)
	switch {
	case !ok:
		http.NotFound(w, r)
	case name == "redeem":
		p.redeem(w, r, s)
	case name == "session":
		p.returnCookie(w, r, s)
	case name == "" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		page, err := previewFiles.ReadFile("preview/index.html")
		if err != nil {
			log.Error("read preview launch page", "err", err)
			writeAppError(w, http.StatusInternalServerError, "internal", "The page could not be opened.")
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, strings.Replace(string(page), "{{parent_origin}}", html.EscapeString(s.ParentOrigin), 1)) //nolint:errcheck // client went away
	default:
		serveAsset(w, r, previewAssets, name)
	}
}

// redeem swaps the ticket of s for its cookie.
func (p *Previews) redeem(w http.ResponseWriter, r *http.Request, s domain.PreviewSession) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeAppError(w, http.StatusMethodNotAllowed, "invalid_request", "Use POST.")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRedeemBody))
	if err != nil {
		writeAppError(w, http.StatusBadRequest, "invalid_request", "The request could not be read.")
		return
	}
	// The parse error may quote the body, and so the ticket: never log it.
	var in pylonv1.RedeemPreviewTicketRequest
	if err := wire.Unmarshal(body, &in); err != nil {
		writeAppError(w, http.StatusBadRequest, "invalid_request", "The request is not valid JSON.")
		return
	}
	if !p.maySee(r.Context(), s) {
		writeNoPreviewAccess(w)
		return
	}
	token, now := newToken(), p.cfg.Now()
	if err := p.cfg.Store.RedeemPreviewTicket(r.Context(), s.ID, s.Host, hashToken(in.GetTicket()), hashToken(token), now); err != nil {
		writeRedeemError(w, err)
		return
	}
	c := &http.Cookie{
		Name: previewCookie, Value: token, Path: "/", MaxAge: int(s.ExpiresAt.Sub(now) / time.Second),
		HttpOnly: true, Secure: true, SameSite: http.SameSiteNoneMode, Partitioned: true,
	}
	if p.tickets.local() != nil {
		c.Name, c.Secure, c.SameSite, c.Partitioned = localPreviewCookie, false, http.SameSiteStrictMode, false
	}
	http.SetCookie(w, c)
	writeAppProto(w, http.StatusOK, &pylonv1.RedeemPreviewTicketResponse{PreviewId: s.ID, ExpiresAt: timestamppb.New(s.ExpiresAt)})
}

// returnCookie tells the launch page whether the browser keeps the cookie.
func (p *Previews) returnCookie(w http.ResponseWriter, r *http.Request, s domain.PreviewSession) {
	if p.checkCookie(w, r, s) {
		w.WriteHeader(http.StatusNoContent)
	}
}

// checkCookie reports whether r has the cookie of s, and otherwise answers it.
func (p *Previews) checkCookie(w http.ResponseWriter, r *http.Request, s domain.PreviewSession) bool {
	name := previewCookie
	if p.tickets.local() != nil {
		name = localPreviewCookie
	}
	token, err := cookieToken(r, name)
	if err != nil {
		writeDuplicateCookie(w)
		return false
	}
	if token == "" || s.CookieHash == "" || subtle.ConstantTimeCompare([]byte(hashToken(token)), []byte(s.CookieHash)) != 1 {
		writeAppError(w, http.StatusUnauthorized, "session_expired", "Your session for this app has ended. Open the app again from WorkFort.")
		return false
	}
	return true
}

// session returns the live preview with this ID, or answers r without one.
func (p *Previews) session(w http.ResponseWriter, r *http.Request, id string) (domain.PreviewSession, domain.PreviewTarget, bool) {
	s, t, err := p.cfg.Store.GetPreviewSession(r.Context(), id, p.cfg.Now())
	if err == nil {
		return s, t, true
	}
	if errors.Is(err, domain.ErrNotFound) {
		writeNoPreview(w)
	} else {
		log.Error("read preview", "preview", id, "err", err)
		writeAppError(w, http.StatusInternalServerError, "internal", "The app could not be opened.")
	}
	return s, t, false
}

func writeNoPreview(w http.ResponseWriter) {
	writeAppError(w, http.StatusNotFound, "no_access", "This app doesn't exist, or you don't have access to it.")
}

func writeNoPreviewAccess(w http.ResponseWriter) {
	writeAppError(w, http.StatusForbidden, "no_access", "This app doesn't exist, or you don't have access to it.")
}

// upstream returns where the target is now, and the transport that leads there.
func (p *Previews) upstream(ctx context.Context, t domain.PreviewTarget) (*url.URL, http.RoundTripper, error) {
	if t.EndpointID == "" {
		if p.cfg.VMs == nil {
			return nil, nil, domain.ErrUnreachable
		}
		return p.cfg.VMs.VMEndpoint(t.VMID, t.EndpointName)
	}
	e, err := p.cfg.Store.GetEndpoint(ctx, t.EndpointID)
	if err != nil {
		return nil, nil, err
	}
	if proto := e.Protocol(); !e.Serving() || e.Address() == "" || (proto != "http" && proto != "https") {
		return nil, nil, domain.ErrUnreachable
	}
	u, err := url.Parse(e.URL)
	return u, http.DefaultTransport, err
}

// forward passes r on to the target, at the path and query of at, for as long as
// the preview lasts, its viewer may see it and lasts says yes.
func (p *Previews) forward(w http.ResponseWriter, r *http.Request, s domain.PreviewSession, t domain.PreviewTarget, at *url.URL, lasts func(domain.PreviewSession) bool) {
	base, transport, err := p.upstream(r.Context(), t)
	if err != nil {
		log.Warn("preview target unavailable", "preview", s.ID, "err", err)
		writePreviewUnreachable(w)
		return
	}
	// The listener's limits are for short requests, not for streams.
	rc := http.NewResponseController(w)
	rc.SetReadDeadline(time.Time{})  //nolint:errcheck // best effort
	rc.SetWriteDeadline(time.Time{}) //nolint:errcheck // best effort
	if r.Context().Err() != nil {
		return // ended meanwhile, which had set them
	}
	r, done := watchRequest(w, r, p.cfg.Recheck, func(ctx context.Context) bool {
		now, _, err := p.cfg.Store.GetPreviewSession(ctx, s.ID, p.cfg.Now())
		return err == nil && lasts(now) && p.maySee(ctx, s)
	})
	defer done()
	proxy := &httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Path, pr.Out.URL.RawPath, pr.Out.URL.RawQuery = cmp.Or(at.Path, "/"), at.RawPath, at.RawQuery
			pr.SetURL(base)
			for _, h := range []http.Header{pr.Out.Header, pr.Out.Trailer} {
				dropClientHeaders(h)
				// Neither Pylon's credentials nor any other of the viewer's.
				h.Del("Cookie")
				h.Del("Authorization")
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			dropOriginHeaders(resp.Header)
			resp.Header.Set("Cache-Control", privateNoStore)
			resp.Header.Set("Referrer-Policy", "no-referrer")
			resp.Header.Set("X-Content-Type-Options", "nosniff")
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if r.Context().Err() == nil {
				log.Warn("preview target unreachable", "preview", s.ID, "err", err)
			}
			writePreviewUnreachable(w)
		},
	}
	proxy.ServeHTTP(w, r)
}

func writePreviewUnreachable(w http.ResponseWriter) {
	writeAppError(w, http.StatusBadGateway, "upstream_unreachable", "The app can't be reached. Reload the page to try again.")
}

// dropOriginHeaders removes the headers with which a target would act on the
// origin that serves it, which is Pylon's to decide about: who may frame, open or
// read it, and its cookies, storage and reports.
func dropOriginHeaders(h http.Header) {
	for name := range h {
		switch n := strings.ToLower(name); {
		case strings.HasPrefix(n, "access-control-"), strings.HasPrefix(n, "content-security-policy"),
			strings.HasPrefix(n, "cross-origin-opener-policy"),
			n == "set-cookie", n == "set-cookie2", n == "clear-site-data", n == "strict-transport-security",
			n == "service-worker-allowed", n == "x-frame-options", n == "alt-svc", n == "nel", n == "report-to",
			n == "reporting-endpoints":
			delete(h, name)
		}
	}
}
