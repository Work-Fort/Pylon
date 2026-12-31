// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/charmbracelet/log"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// Live Design previews (pylon.v1 preview.proto) show a running server to one
// signed-in viewer, in one of two ways:
//
//   - Relay passes on the requests of the viewer's client, which signs in to
//     Pylon's own API for each.
//   - ServeOrigin serves the preview at a host of its own for a frame of the app
//     shell. The host only says which preview is meant: every request needs the
//     cookie that a ticket was swapped for.

const (
	// previewTTL is how long a preview lasts.
	previewTTL       = 12 * time.Hour
	previewTicketTTL = 60 * time.Second
)

// previewLabel matches the ID of a preview, which is also the first label of its
// host. No route may have such a host.
var previewLabel = regexp.MustCompile(`^pv-[0-9a-f]{32}$`)

var (
	// ErrPreviewDenied means that the viewer may not see the preview, or that
	// this couldn't be found out.
	ErrPreviewDenied = errors.New("no access to this preview")
	// ErrPreviewUnavailable means that this Pylon has no origins for previews.
	ErrPreviewUnavailable = errors.New("no app domain for previews")
	// ErrBadParentOrigin means that a parent origin isn't an origin.
	ErrBadParentOrigin = errors.New("parent_origin is not an origin")
	// ErrForeignParentOrigin means that a parent origin isn't the fort's.
	ErrForeignParentOrigin = errors.New("parent_origin is not the origin of this fort")
	// ErrBadPreviewTarget means that a target can't be registered.
	ErrBadPreviewTarget = errors.New("not a usable preview target")
)

// PreviewStore is what previews need of the store.
type PreviewStore interface {
	domain.PreviewStore
	GetEndpoint(ctx context.Context, id string) (domain.Endpoint, error)
}

// PreviewConfig configures Previews.
type PreviewConfig struct {
	Store PreviewStore
	// Access decides who may see a preview. Without it nobody may, except with
	// SingleUser.
	Access domain.PreviewAccess
	// SingleUser says that Pylon itself signs in the one user of a computer, who
	// may see every preview if there is no Access.
	SingleUser bool
	// VMs reaches the endpoints of VMs. Nil refuses them as targets.
	VMs domain.VMEndpoints
	// LocalShellURL is where the app shell of a single computer is. Optional.
	LocalShellURL string
	// Recheck is how often an open request checks that its viewer may still see
	// the preview; 0 means 5 seconds.
	Recheck time.Duration
	Now     func() time.Time // time.Now when nil
}

// Previews registers preview targets and serves previews of them.
type Previews struct {
	cfg     PreviewConfig
	tickets *Tickets // has the app domain or local origins; may be nil
	// port is where browsers reach the app domain; 0 means the default port.
	port *atomic.Uint32
	// publicURL is Pylon's own address, where the app shell is too.
	publicURL atomic.Pointer[string]

	mu      sync.Mutex
	open    map[string]*openPreview // by preview ID
	allowed map[string]time.Time    // when Access last allowed a preview, by ID
	pruned  time.Time
}

// openPreview tracks the requests of one preview, while it has any.
type openPreview struct {
	*live
	users int // guarded by Previews.mu
}

func newPreviews(cfg PreviewConfig, t *Tickets, port *atomic.Uint32, publicURL string) *Previews {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Recheck == 0 {
		cfg.Recheck = recheckInterval
	}
	p := &Previews{
		cfg: cfg, tickets: t, port: port,
		open: map[string]*openPreview{}, allowed: map[string]time.Time{},
	}
	p.publicURL.Store(&publicURL)
	return p
}

// Previews returns nil without Config.Previews.
func (g *Registry) Previews() *Previews { return g.plane.previews }

// OriginPattern is the CSP source that matches the origins of all previews, or
// "" when there are none. It comes only from Pylon's own settings and listeners.
func (p *Previews) OriginPattern() string {
	if p == nil || p.tickets.appDomain() == "" {
		return ""
	}
	return p.origin("*." + p.tickets.appDomain())
}

// origin is the origin of host, which is under the app domain.
func (p *Previews) origin(host string) string { return p.scheme() + "://" + p.authority(host) }

func (p *Previews) scheme() string {
	if p.tickets.local() != nil {
		return "http"
	}
	return "https"
}

func (p *Previews) authority(host string) string {
	if l := p.tickets.local(); l != nil {
		return l.authority(host)
	}
	if port := p.port.Load(); port != 0 && port != 443 {
		return net.JoinHostPort(host, strconv.Itoa(int(port)))
	}
	return host
}

// previewAt returns the preview whose host a Host header names. On a single
// computer the port must be right too, as for apps.
func (p *Previews) previewAt(hostHeader string) (id, host string, ok bool) {
	if p == nil || p.tickets.appDomain() == "" {
		return "", "", false
	}
	host = strings.ToLower(hostHeader)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	id, parent, _ := strings.Cut(host, ".")
	if parent != p.tickets.appDomain() || !previewLabel.MatchString(id) {
		return "", "", false
	}
	if l := p.tickets.local(); l != nil && strings.ToLower(hostHeader) != l.authority(host) {
		return "", "", false
	}
	return id, host, true
}

// previewHost reports whether host is, or could become, that of a preview.
func previewHost(host string) bool {
	label, _, _ := strings.Cut(host, ".")
	return previewLabel.MatchString(label)
}

// Register stores a target and returns its ref. The caller has checked that it
// comes from a service or operator. It returns ErrBadPreviewTarget for a target
// that this Pylon doesn't have.
func (p *Previews) Register(ctx context.Context, in *pylonv1.CreatePreviewTargetRequest) (string, error) {
	t := domain.PreviewTarget{Ref: "pvref_" + randomHex(16), CreatedAt: p.cfg.Now().UTC()}
	switch {
	case in.GetNexus() != nil:
		t.VMID, t.EndpointName = in.GetNexus().GetVmId(), in.GetNexus().GetEndpointName()
		if !safeSegment(t.VMID) || !safeSegment(t.EndpointName) {
			return "", fmt.Errorf("%w: vm_id and endpoint_name must each be a plain name", ErrBadPreviewTarget)
		}
		if p.cfg.VMs == nil {
			return "", fmt.Errorf("%w: this Pylon doesn't follow a Nexus", ErrBadPreviewTarget)
		}
	case in.GetLocal() != nil:
		t.EndpointID = in.GetLocal().GetEndpointId()
		if t.EndpointID == "" {
			return "", fmt.Errorf("%w: endpoint_id is required", ErrBadPreviewTarget)
		}
		e, err := p.cfg.Store.GetEndpoint(ctx, t.EndpointID)
		if errors.Is(err, domain.ErrNotFound) {
			return "", fmt.Errorf("%w: the endpoint isn't registered here", ErrBadPreviewTarget)
		}
		if err != nil {
			return "", err
		}
		if proto := e.Protocol(); proto != "http" && proto != "https" {
			return "", fmt.Errorf("%w: the endpoint must be http or https", ErrBadPreviewTarget)
		}
	default:
		return "", fmt.Errorf("%w: either nexus or local is required", ErrBadPreviewTarget)
	}
	return t.Ref, p.cfg.Store.CreatePreviewTarget(ctx, t)
}

// safeSegment reports whether s can be one segment of a URL path as it is.
func safeSegment(s string) bool {
	return s != "" && len(s) <= 256 && s != "." && !strings.Contains(s, "..") &&
		!strings.ContainsFunc(s, func(r rune) bool {
			return r <= ' ' || r > '~' || strings.ContainsRune(`/\%?#`, r)
		})
}

// Unregister deletes a target and ends its previews at once. It returns
// domain.ErrNotFound for an unknown ref.
func (p *Previews) Unregister(ctx context.Context, ref string) error {
	ids, err := p.cfg.Store.DeletePreviewTarget(ctx, ref)
	if err != nil {
		return err
	}
	p.end(ids...)
	return nil
}

// Create opens a preview of the target ref for viewer, a signed-in person.
// Without a parentOrigin it is only for Relay. It returns domain.ErrNotFound for
// an unknown ref, and the errors above. Never log the answer.
func (p *Previews) Create(ctx context.Context, viewer domain.Claims, ref, parentOrigin string) (*pylonv1.CreatePreviewResponse, error) {
	if parentOrigin != "" {
		if err := p.checkParent(parentOrigin); err != nil {
			return nil, err
		}
	}
	if _, err := p.cfg.Store.GetPreviewTarget(ctx, ref); err != nil {
		return nil, err
	}
	now := p.cfg.Now()
	s := domain.PreviewSession{
		ID: "pv-" + randomHex(16), Ref: ref, Issuer: viewer.Issuer, Subject: viewer.Subject, ExpiresAt: now.Add(previewTTL),
	}
	if !p.maySee(ctx, s) {
		return nil, ErrPreviewDenied
	}
	out := &pylonv1.CreatePreviewResponse{PreviewId: s.ID, ExpiresAt: timestamppb.New(s.ExpiresAt)}
	if parentOrigin != "" {
		parent := p.tickets.appDomain()
		if parent == "" { // since checkParent
			return nil, ErrPreviewUnavailable
		}
		ticket := newToken()
		s.Host, s.ParentOrigin = s.ID+"."+parent, parentOrigin
		s.TicketHash, s.TicketExpiresAt = hashToken(ticket), now.Add(previewTicketTTL)
		out.Origin = p.origin(s.Host)
		out.LaunchUrl = out.Origin + previewPrefix + "#" + ticket
	}
	if err := p.cfg.Store.CreatePreviewSession(ctx, s, now); err != nil {
		return nil, err
	}
	return out, nil
}

// checkParent reports why a preview can't be framed by a page of this origin.
func (p *Previews) checkParent(origin string) error {
	if canonical, ok := originOf(origin); !ok || canonical != origin {
		return ErrBadParentOrigin
	}
	if p.tickets.appDomain() == "" {
		return ErrPreviewUnavailable
	}
	shells := []string{*p.publicURL.Load()}
	if p.tickets.local() != nil || p.cfg.SingleUser {
		shells = append(shells, p.cfg.LocalShellURL)
	}
	for _, shell := range shells {
		if own, ok := originOf(shell); ok && own == origin {
			return nil
		}
	}
	return ErrForeignParentOrigin
}

// originOf returns the origin of an http or https URL as browsers write it.
func originOf(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil {
		return "", false
	}
	host := strings.ToLower(u.Host)
	if port := map[string]string{"http": ":80", "https": ":443"}[u.Scheme]; strings.HasSuffix(host, port) {
		host = strings.TrimSuffix(host, port)
	}
	return u.Scheme + "://" + host, true
}

// Delete ends the preview at once. Its viewer may do so, and a service of the
// fort; everyone else gets ErrPreviewDenied. It returns domain.ErrNotFound for
// an unknown preview.
func (p *Previews) Delete(ctx context.Context, id string, c domain.Claims, service bool) error {
	s, _, err := p.cfg.Store.GetPreviewSession(ctx, id, p.cfg.Now())
	if err != nil {
		return err
	}
	if !service && !isViewer(s, c) {
		return ErrPreviewDenied
	}
	if err := p.cfg.Store.DeletePreviewSession(ctx, id); err != nil {
		return err
	}
	p.end(id)
	return nil
}

// isViewer reports whether c is the person who created s.
func isViewer(s domain.PreviewSession, c domain.Claims) bool {
	return c.AuthMethod == domain.AuthOIDC && !c.Machine && c.Subject != "" && c.Subject == s.Subject && c.Issuer == s.Issuer
}

// maySee asks whether the viewer of s may see its target now, and remembers a
// yes for a moment.
func (p *Previews) maySee(ctx context.Context, s domain.PreviewSession) bool {
	ok := p.cfg.SingleUser
	if p.cfg.Access != nil {
		var err error
		if ok, err = p.cfg.Access.MaySeePreview(ctx, s.Ref, s.Issuer, s.Subject); err != nil {
			ok = false
			if ctx.Err() == nil {
				log.Warn("preview refused: the access check failed", "preview", s.ID, "err", err)
			}
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.cfg.Now()
	if now.Sub(p.pruned) >= time.Minute {
		for id, at := range p.allowed {
			if now.Sub(at) >= p.cfg.Recheck {
				delete(p.allowed, id)
			}
		}
		p.pruned = now
	}
	if ok {
		p.allowed[s.ID] = now
	} else {
		delete(p.allowed, s.ID)
	}
	return ok
}

// sawRecently is maySee for one of many requests: a page of a development server
// can load hundreds of files, so a recent yes counts.
func (p *Previews) sawRecently(ctx context.Context, s domain.PreviewSession) bool {
	p.mu.Lock()
	at, ok := p.allowed[s.ID]
	p.mu.Unlock()
	if ok && p.cfg.Now().Sub(at) < p.cfg.Recheck {
		return true
	}
	return p.maySee(ctx, s)
}

// track runs next so that end can end it. next must read the session itself:
// then a session deleted before that isn't found, and one deleted later has its
// requests ended.
func (p *Previews) track(w http.ResponseWriter, r *http.Request, id string, next http.HandlerFunc) {
	p.mu.Lock()
	o := p.open[id]
	if o == nil {
		o = &openPreview{live: newLive()}
		p.open[id] = o
	}
	o.users++
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if o.users--; o.users == 0 && p.open[id] == o {
			delete(p.open, id)
		}
	}()
	o.serve(next, w, r)
}

// end closes every request and connection of the previews. The store no longer
// has them.
func (p *Previews) end(ids ...string) {
	for _, id := range ids {
		p.mu.Lock()
		o := p.open[id]
		delete(p.open, id)
		delete(p.allowed, id)
		p.mu.Unlock()
		if o != nil {
			o.end()
		}
	}
}
