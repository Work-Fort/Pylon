// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/charmbracelet/log"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/Work-Fort/Pylon/internal/domain"
)

const (
	defaultPageSize = 50
	maxPageSize     = 200
)

// Registry stores routes and endpoints and keeps the listeners serving the
// active routes.
type Registry struct {
	store domain.RouteStore
	binds Binds
	certs func(host string) (*tls.Certificate, error)
	// issued is nil on a Pylon that gets no certificates.
	issued IssuedCertificates
	plane  *plane
	now    func() time.Time
	// reserved holds Pylon's own listen ports (API, mTLS, metrics).
	reserved map[uint32]bool
	changed  func(context.Context)
	// issuerURL is Config.IssuerURL.
	issuerURL string
	// localAuth is Config.LocalAuth.
	localAuth bool

	mu sync.Mutex
	// publicURL is the setting public_url.
	publicURL string
	status    map[string]*pylonv1.RouteStatus // from the last apply

	// serving holds the oldest active http or https route to each endpoint, by
	// endpoint ID, from the last apply.
	serving atomic.Pointer[map[string]domain.EndpointRoute]
}

// Config configures a Registry.
type Config struct {
	Store     domain.RouteStore
	Binds     Binds
	Bundles   *Bundles
	Validator domain.TokenValidator
	// Projects says who may use authenticated routes, and open services and test
	// builds on ticket routes. Nil lets nobody.
	Projects domain.ProjectAccess
	// Roles says who holds the Hive role an authenticated route asks for. Nil
	// means that nobody does.
	Roles domain.RoleAccess
	// EndpointsChanged is called after endpoints changed. It must not call the
	// Registry. Optional.
	EndpointsChanged func(context.Context)
	// Tickets serves ticket routes. Nil refuses them.
	Tickets *Tickets
	// IssuerURL is the sign-in provider, whose address is protected like that
	// of a service. Empty when Pylon itself signs users in.
	IssuerURL string
	// PublicURL is Pylon's own address, which is protected like that of a
	// service. While it is empty, only super admins add or enable routes, except
	// with LocalAuth.
	PublicURL string
	// LocalAuth says that Pylon itself signs in the one user of a computer.
	LocalAuth bool
	// Reserved lists Pylon's own listen ports; routes can't take them.
	Reserved []uint32
	// Certificates returns the certificate for the host of a route stored
	// before Listener.certificate existed. It is called at every handshake, so
	// it should answer from memory. A route it has no certificate for stays
	// pending. Nil leaves all those routes pending.
	Certificates func(host string) (*tls.Certificate, error)
	// Issued has the certificates of all other https and tls terminate routes.
	// Nil leaves them pending.
	Issued IssuedCertificates
	// InternalUpstreamCAs verify the services of routes with tls_ca_source
	// internal, and nothing else. Nil refuses such routes, and fails stored ones.
	InternalUpstreamCAs *x509.CertPool
	// ChallengeAddrs are the addresses, as ip:port, where Pylon always answers
	// the tls-alpn-01 challenges of CAs, whether a route listens there or not.
	ChallengeAddrs []string
}

// Caller is what the caller of a Registry method may do. The zero value may
// do nothing.
type Caller struct {
	// Operator may manage the routes and endpoints of every project. Only
	// operators manage tcp, udp and tls routes and those that pin the TLS
	// identity of their service, and open new listeners.
	Operator bool
	// Project reports whether the caller may manage a project's routes and
	// list its endpoints. Nil means none.
	Project func(projectID string) bool
	// Open is the grant that open access needs.
	Open bool
	// SuperAdmin may loosen what keeps host names from public certificates and
	// projects from each other's names, and decide where routes on the
	// addresses of services and of Pylon itself lead.
	SuperAdmin bool
	// Source is the endpoint source the caller's identity stands for, if any.
	// Operators stand for domain.SourceOperator without it.
	Source string
}

func (c Caller) may(projectID string) bool {
	return c.Operator || (c.Project != nil && c.Project(projectID))
}

// New returns a Registry. Call Load to start serving the stored routes.
func New(cfg Config) *Registry {
	reserved := map[uint32]bool{}
	for _, p := range cfg.Reserved {
		if p != 0 {
			reserved[p] = true
		}
	}
	if cfg.Tickets != nil {
		cfg.Tickets.projects = cfg.Projects
	}
	p := newPlane(cfg.Validator, cfg.Projects, cfg.Roles, cfg.Bundles, cfg.Tickets)
	p.internalUpstreamCAs = cfg.InternalUpstreamCAs
	if cfg.Issued != nil {
		p.challenge, p.challengeAddrs = cfg.Issued.Challenge, cfg.ChallengeAddrs
	}
	return &Registry{
		reserved:  reserved,
		issued:    cfg.Issued,
		store:     cfg.Store,
		binds:     cfg.Binds,
		certs:     cfg.Certificates,
		plane:     p,
		changed:   cfg.EndpointsChanged,
		issuerURL: cfg.IssuerURL,
		publicURL: cfg.PublicURL,
		localAuth: cfg.LocalAuth,
		now:       func() time.Time { return time.Now().UTC() },
		status:    map[string]*pylonv1.RouteStatus{},
	}
}

// Load starts serving the stored routes.
func (g *Registry) Load(ctx context.Context) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.reload(ctx)
}

// Change is a change of what routes may use. Nil fields stay as they are.
type Change struct {
	Binds *Binds
	// AppDomain must have passed applaunch.CheckDomain, or be empty, which
	// turns ticket routes off. It needs Config.Tickets, without local origins.
	AppDomain *string
	// PublicURL is an https origin or empty. It is refused with an Error while
	// enabled routes are on its address.
	PublicURL *string
	// Store, if set, saves the change before it applies. No route changes
	// between the check of PublicURL and this. If it fails, nothing applies.
	Store func() error
}

// Reconfigure applies c to the running routes at once. Stored routes that no
// longer fit are failed and no longer served, and those that fit again are
// served again.
func (g *Registry) Reconfigure(ctx context.Context, c Change) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	t := g.plane.tickets
	hasDomain := t != nil && t.local() == nil
	if c.AppDomain != nil && *c.AppDomain != "" && !hasDomain {
		return errors.New("this Pylon can't open apps under a domain")
	}
	if c.PublicURL != nil {
		if err := g.checkPublicURL(ctx, *c.PublicURL); err != nil {
			return err
		}
	}
	if c.Store != nil {
		if err := c.Store(); err != nil {
			return err
		}
	}
	if c.AppDomain != nil && hasDomain {
		t.domain.Store(c.AppDomain)
	}
	if c.PublicURL != nil {
		g.publicURL = *c.PublicURL
	}
	if c.Binds != nil {
		g.binds = *c.Binds
	}
	// The change is stored: finish applying it even if the caller left.
	return g.reload(context.WithoutCancel(ctx))
}

// Close stops every route listener. It waits for open requests, at most for
// the shutdown grace period.
func (g *Registry) Close() { g.plane.close() }

// Create checks and stores a new route.
func (g *Registry) Create(ctx context.Context, in *pylonv1.Route, c Caller) (*pylonv1.Route, error) {
	r := cloneInput(in)
	// A missing project is invalid_route, from check.
	if r.GetProjectId() != "" && !c.may(r.GetProjectId()) {
		return nil, &Error{Code: CodeForbidden, Message: "You can't manage routes of this project.", Field: "route.project_id"}
	}
	r.Id = "rte_" + randomHex(8)
	r.Revision = 1
	ts := timestamppb.New(g.now())
	r.CreatedAt, r.UpdatedAt = ts, ts

	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.check(ctx, nil, r, c); err != nil {
		return nil, err
	}
	rec, err := record(r)
	if err != nil {
		return nil, err
	}
	take, err := g.publicName(ctx, nil, r)
	if err != nil {
		return nil, err
	}
	if err := g.store.CreateRoute(ctx, rec, take); err != nil {
		return nil, nameLimit(err, take)
	}
	// The write committed: finish applying it even if the caller left.
	if err := g.reload(context.WithoutCancel(ctx)); err != nil {
		return nil, err
	}
	return g.output(r), nil
}

// Get returns a route, or a not_found Error, also when the caller may not
// see it.
func (g *Registry) Get(ctx context.Context, id string, c Caller) (*pylonv1.Route, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	r, err := g.get(ctx, id, c)
	if err != nil {
		return nil, err
	}
	return g.output(r), nil
}

// List returns one page of the routes the caller may manage, newest first.
func (g *Registry) List(ctx context.Context, projectID string, limit uint32, pageToken string, c Caller) ([]*pylonv1.Route, string, error) {
	offset, ok := pageOffset(pageToken)
	if !ok {
		return nil, "", invalid("page_token", "page_token is not valid.")
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	all, err := g.all(ctx)
	if err != nil {
		return nil, "", err
	}
	var match []*pylonv1.Route
	for _, r := range all {
		if (projectID == "" || r.GetProjectId() == projectID) && c.may(r.GetProjectId()) {
			match = append(match, r)
		}
	}
	match, next := page(match, offset, limit)
	out := make([]*pylonv1.Route, 0, len(match))
	for _, r := range match {
		out = append(out, g.output(r))
	}
	return out, next, nil
}

// pageOffset reads a page token. It reports false for one page never made.
func pageOffset(token string) (int, bool) {
	if token == "" {
		return 0, true
	}
	n, err := strconv.Atoi(token)
	return n, err == nil && n >= 0
}

// page returns at most limit items from offset on, and the token of the next
// page if there are more.
func page[T any](all []T, offset int, limit uint32) ([]T, string) {
	size := defaultPageSize
	if limit > 0 {
		size = int(min(limit, maxPageSize))
	}
	offset = min(offset, len(all))
	end := min(offset+size, len(all))
	if end < len(all) {
		return all[offset:end], strconv.Itoa(end)
	}
	return all[offset:end], ""
}

// Update replaces a route's listener, upstream, access, display name or
// enabled state.
func (g *Registry) Update(ctx context.Context, id string, in *pylonv1.Route, baseRevision int64, disabled *bool, c Caller) (*pylonv1.Route, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	cur, err := g.get(ctx, id, c)
	if err != nil {
		return nil, err
	}
	if err := protocolAllowed(cur, c); err != nil {
		return nil, err
	}
	if err := pinAllowed(cur, nil, c); err != nil {
		return nil, err
	}
	if baseRevision != cur.GetRevision() {
		return nil, &Error{Code: CodeStaleRevision, Message: fmt.Sprintf("The route is at revision %d.", cur.GetRevision()), Field: "base_revision"}
	}
	r := cloneInput(in)
	r.Id, r.ProjectId = cur.GetId(), cur.GetProjectId()
	r.Revision = cur.GetRevision() + 1
	r.CreatedAt, r.UpdatedAt = cur.GetCreatedAt(), timestamppb.New(g.now())
	isDisabled := disabledRoute(cur)
	if disabled != nil {
		isDisabled = *disabled
	}
	if isDisabled {
		r.Status = &pylonv1.RouteStatus{State: pylonv1.RouteState_ROUTE_STATE_DISABLED}
	}
	if err := g.check(ctx, cur, r, c); err != nil {
		return nil, err
	}
	rec, err := record(r)
	if err != nil {
		return nil, err
	}
	take, err := g.publicName(ctx, cur, r)
	if err != nil {
		return nil, err
	}
	if err := g.store.UpdateRoute(ctx, rec, take); err != nil {
		return nil, nameLimit(err, take)
	}
	if err := g.reload(context.WithoutCancel(ctx)); err != nil {
		return nil, err
	}
	return g.output(r), nil
}

// Delete removes a route and stops serving it. Its upgraded connections are
// closed too; Delete doesn't wait for requests in progress.
func (g *Registry) Delete(ctx context.Context, id string, c Caller) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	cur, err := g.get(ctx, id, c)
	if err != nil {
		return err
	}
	if err := protocolAllowed(cur, c); err != nil {
		return err
	}
	if err := pinAllowed(cur, nil, c); err != nil {
		return err
	}
	err = g.store.DeleteRoute(ctx, id)
	if errors.Is(err, domain.ErrNotFound) {
		return notFound()
	}
	if err != nil {
		return err
	}
	return g.reload(context.WithoutCancel(ctx))
}

// protocolAllowed refuses tcp, udp and tls routes to anyone but operators.
func protocolAllowed(r *pylonv1.Route, c Caller) error {
	if p := r.GetListener().GetProtocol(); !c.Operator && !isHTTP(p) {
		return &Error{Code: CodeForbidden, Message: "Only operators can manage " + protoName(p) + " routes.", Field: "route.listener.protocol"}
	}
	return nil
}

// servesAlike reports whether r, an update of cur, differs from it at most in
// its display name and in being disabled. A nil cur is a new route.
func servesAlike(cur, r *pylonv1.Route) bool {
	if cur == nil {
		return false
	}
	a, b := cloneInput(cur), cloneInput(r)
	a.DisplayName, b.DisplayName = "", ""
	Normalize(a)
	return proto.Equal(a, b)
}

func disabledRoute(r *pylonv1.Route) bool {
	return r.GetStatus().GetState() == pylonv1.RouteState_ROUTE_STATE_DISABLED
}

// listenerOpen reports whether an enabled route in all already opened r's
// listener. all may hold the stored version of r: an enabled route keeps the
// listener it has, and a disabled one may stay on its own while disabled.
func (g *Registry) listenerOpen(r *pylonv1.Route, all []*pylonv1.Route) bool {
	l := r.GetListener()
	for _, o := range all {
		ol := o.GetListener()
		if disabledRoute(o) && (o.GetId() != r.GetId() || !disabledRoute(r)) {
			continue
		}
		if ol.GetProtocol() != l.GetProtocol() || ol.GetPort() != l.GetPort() || ol.GetBind().GetScope() != l.GetBind().GetScope() {
			continue
		}
		if l.GetBind().GetAddress() == "" {
			// All addresses of the scope: one address isn't enough.
			if ol.GetBind().GetAddress() == "" {
				return true
			}
			continue
		}
		want, err := g.binds.Addresses(l.GetBind())
		if err != nil {
			return false
		}
		have, err := g.binds.Addresses(ol.GetBind())
		if err == nil && slices.Contains(have, want[0]) {
			return true
		}
	}
	return false
}

// check validates r and checks its bind, upstream and conflicts, and that
// the caller may use its protocol, listener and access mode. cur is the
// stored version that r replaces, or nil.
//
// Disabling or renaming a route works whatever became of its address, endpoint
// or host since it was stored: reload decides whether it is served.
func (g *Registry) check(ctx context.Context, cur, r *pylonv1.Route, c Caller) error {
	Normalize(r)
	sameName := keepsName(cur, r)
	// A route from before Listener.certificate existed keeps its operator
	// certificate while it keeps its host.
	if err := validate(r, sameName && cur.GetListener().GetCertificate() == nil); err != nil {
		return err
	}
	if err := protocolAllowed(r, c); err != nil {
		return err
	}
	if err := pinAllowed(cur, r, c); err != nil {
		return err
	}
	if err := g.checkCeremony(ctx, r); err != nil {
		return err
	}
	if r.GetAccess().GetMode() == pylonv1.RouteAccessMode_ROUTE_ACCESS_MODE_OPEN && !c.Open {
		return &Error{Code: CodeOpenAccessDenied, Message: "Open access needs a policy grant you don't have.", Field: "route.access.mode"}
	}
	if err := g.checkService(ctx, cur, r, c); err != nil {
		return err
	}
	if servesAlike(cur, r) {
		if disabledRoute(cur) && !disabledRoute(r) {
			// reload doesn't check who may open a listener or share a host, and
			// serves a route with an unprotected hop as unavailable.
			return g.checkOthers(ctx, r, c)
		}
		return nil
	}
	if err := g.plane.tickets.checkRoute(r); err != nil {
		return err
	}
	if _, err := g.addresses(r); err != nil {
		return err
	}
	if !sameName {
		rules, err := g.nameRules(ctx)
		if err != nil {
			return err
		}
		if err := rules.check(r); err != nil {
			return err
		}
	}
	if err := ReservedConflict(r, g.reserved); err != nil {
		return err
	}
	if _, err := g.upstream(ctx, r); errors.Is(err, domain.ErrNotFound) {
		return errEndpointNotAllowed()
	} else if err != nil {
		return err
	}
	return g.checkOthers(ctx, r, c)
}

// checkOthers checks r against the other stored routes: that its listener is
// open, unless the caller may open one, and that it can share it and its host.
// It also checks that the route may forward the Authorization header, and that
// Pylon has the CAs it asks for.
func (g *Registry) checkOthers(ctx context.Context, r *pylonv1.Route, c Caller) error {
	if err := g.plane.checkInternalCA(r); err != nil {
		return err
	}
	if err := g.checkForwarding(ctx, r); err != nil {
		return err
	}
	all, err := g.all(ctx)
	if err != nil {
		return err
	}
	if !c.Operator && !g.listenerOpen(r, all) {
		return &Error{Code: CodeForbidden, Message: "Only operators can open a new listener. Use the address and port of one that is already open.", Field: "route.listener"}
	}
	if err := Conflict(r, all); err != nil {
		return err
	}
	if err := sameSource(r, all); err != nil {
		return err
	}
	return nil
}

func errEndpointNotAllowed() *Error {
	return &Error{Code: CodeUpstreamNotAllowed, Message: "The endpoint isn't registered for this project.", Field: "route.upstream.service_endpoint.endpoint_id"}
}

// upstream resolves the endpoint URL a route names (nil for a static
// bundle, and for an endpoint that takes no traffic now), refusing upstreams
// not registered for the route's project. It returns domain.ErrNotFound when
// the endpoint doesn't exist, and errUnprotectedHop when the route must not send
// the Authorization header there.
func (g *Registry) upstream(ctx context.Context, r *pylonv1.Route) (*url.URL, error) {
	if sb := r.GetUpstream().GetStaticBundle(); sb != nil {
		// Files of a ticket route come from TicketConfig.Files, which answers only
		// for a user, so a missing build shows when somebody opens the app.
		if !isTicket(r) && !g.plane.bundles.Exists(r.GetProjectId(), sb) {
			return nil, &Error{Code: CodeUpstreamNotAllowed, Message: "The app's bundle isn't available to this project.", Field: "route.upstream.static_bundle"}
		}
		return nil, nil
	}
	id := r.GetUpstream().GetServiceEndpoint().GetEndpointId()
	e, err := g.store.GetEndpoint(ctx, id)
	if err != nil {
		return nil, err
	}
	if e.ProjectID != r.GetProjectId() {
		return nil, errEndpointNotAllowed()
	}
	if e.Source == domain.SourceNexus && r.GetListener().GetTlsMode() == pylonv1.TlsMode_TLS_MODE_PASSTHROUGH {
		return nil, invalid("route.listener.tls_mode", "A route to a Nexus endpoint can't pass tls through.")
	}
	u, err := url.Parse(e.URL)
	if err != nil {
		return nil, fmt.Errorf("endpoint %s: %w", id, err)
	}
	if !slices.Contains(EndpointSchemes(r.GetListener().GetProtocol()), u.Scheme) {
		return nil, &Error{Code: CodeUpstreamNotAllowed, Message: "The endpoint's protocol doesn't fit a " + protoName(r.GetListener().GetProtocol()) + " listener.", Field: "route.upstream.service_endpoint.endpoint_id"}
	}
	if err := checkHop(r, e); err != nil {
		return nil, err
	}
	if !e.Serving() {
		return nil, nil
	}
	return u, nil
}

// reload applies the stored routes to the listeners and records statuses.
func (g *Registry) reload(ctx context.Context) error {
	all, err := g.all(ctx)
	if err != nil {
		return err
	}
	policies, err := g.networkPolicies(ctx)
	if err != nil {
		return err
	}
	rules, err := g.nameRules(ctx)
	if err != nil {
		return err
	}
	status := map[string]*pylonv1.RouteStatus{}
	var targets []target
	var names certificateNames
	for _, r := range all {
		if disabledRoute(r) {
			status[r.GetId()] = &pylonv1.RouteStatus{State: pylonv1.RouteState_ROUTE_STATE_DISABLED}
			continue
		}
		l := r.GetListener()
		t := target{route: r}
		st := &pylonv1.RouteStatus{State: pylonv1.RouteState_ROUTE_STATE_ACTIVE}
		if !isHTTP(l.GetProtocol()) {
			networks, ok := policies[r.GetAccess().GetPolicyRef()]
			if !ok {
				status[r.GetId()] = &pylonv1.RouteStatus{State: pylonv1.RouteState_ROUTE_STATE_FAILED,
					Message: "Network policy " + r.GetAccess().GetPolicyRef() + " isn't configured on this Pylon."}
				continue
			}
			t.networks = networks
		}
		if terminates(l) {
			if l.GetCertificate() != nil {
				// The project may have lost the name since the route was stored.
				if rerr := rules.check(r); rerr != nil {
					status[r.GetId()] = &pylonv1.RouteStatus{State: pylonv1.RouteState_ROUTE_STATE_FAILED, Message: rerr.Message}
					continue
				}
				names.add(r)
			}
			cert, wait := g.routeCertificate(l)
			if wait != nil {
				if g.issued == nil || l.GetCertificate().GetSource() != domain.CertificateInternal {
					status[r.GetId()] = wait
					continue
				}
				// The CA may check the name on this very listener.
				t.waiting, st = true, wait
			}
			t.cert = cert
		}
		if rerr := ReservedConflict(r, g.reserved); rerr != nil {
			status[r.GetId()] = &pylonv1.RouteStatus{State: pylonv1.RouteState_ROUTE_STATE_FAILED, Message: rerr.Message}
			continue
		}
		// Pylon may have lost its internal CAs since the route was stored. A hop
		// without tls, or with other CAs, is never used instead.
		rerr := validateUpstreamTLS(r)
		if rerr == nil {
			rerr = g.plane.checkInternalCA(r)
		}
		if rerr != nil {
			status[r.GetId()] = &pylonv1.RouteStatus{State: pylonv1.RouteState_ROUTE_STATE_FAILED, Message: rerr.Message}
			continue
		}
		// The app domain may have changed since the route was stored.
		if rerr := g.plane.tickets.checkRoute(r); rerr != nil {
			status[r.GetId()] = &pylonv1.RouteStatus{State: pylonv1.RouteState_ROUTE_STATE_FAILED, Message: rerr.Message}
			continue
		}
		// So may the hosts of services and of Pylon.
		if herr := g.checkAppHost(ctx, r); herr != nil {
			var re *Error
			if !errors.As(herr, &re) {
				return herr
			}
			status[r.GetId()] = &pylonv1.RouteStatus{State: pylonv1.RouteState_ROUTE_STATE_FAILED, Message: re.Message}
			continue
		}
		addrs, berr := g.addresses(r)
		u, uerr := g.upstream(ctx, r)
		if errors.Is(uerr, domain.ErrNotFound) {
			uerr = nil // a deleted endpoint is one that takes no traffic
		}
		if errors.Is(uerr, errUnprotectedHop) {
			// Its source moved the endpoint since the route was stored.
			log.Warn("route is unavailable: "+errUnprotectedHop.Message, "route", r.GetId(), "endpoint", r.GetUpstream().GetServiceEndpoint().GetEndpointId())
			uerr = nil
		}
		switch {
		case berr != nil:
			status[r.GetId()] = &pylonv1.RouteStatus{State: pylonv1.RouteState_ROUTE_STATE_FAILED, Message: berr.Message}
			continue
		case uerr != nil:
			msg := "The upstream isn't available."
			var re *Error
			if errors.As(uerr, &re) {
				msg = re.Message
			}
			status[r.GetId()] = &pylonv1.RouteStatus{State: pylonv1.RouteState_ROUTE_STATE_FAILED, Message: msg}
			continue
		}
		t.addresses, t.endpoint = addrs, u
		t.unavailable = u == nil && r.GetUpstream().GetServiceEndpoint() != nil
		targets = append(targets, t)
		status[r.GetId()] = st
	}
	for id, msg := range g.plane.apply(targets) {
		status[id] = &pylonv1.RouteStatus{State: pylonv1.RouteState_ROUTE_STATE_FAILED, Message: msg}
	}
	g.status = status
	serving := g.endpointRoutes(all)
	g.serving.Store(&serving)
	// After the listeners that answer the CA are up.
	if g.issued != nil {
		g.issued.Want(names)
	}
	return nil
}

// get returns a stored route, or not_found when it doesn't exist or the
// caller may not manage it, so that it never shows which one it is.
func (g *Registry) get(ctx context.Context, id string, c Caller) (*pylonv1.Route, error) {
	rec, err := g.store.GetRoute(ctx, id)
	if errors.Is(err, domain.ErrNotFound) {
		return nil, notFound()
	}
	if err != nil {
		return nil, err
	}
	if !c.may(rec.ProjectID) {
		return nil, notFound()
	}
	return parse(rec)
}

func (g *Registry) all(ctx context.Context) ([]*pylonv1.Route, error) {
	recs, err := g.store.ListRoutes(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]*pylonv1.Route, 0, len(recs))
	for _, rec := range recs {
		r, err := parse(rec)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

// output is r with its current status.
func (g *Registry) output(r *pylonv1.Route) *pylonv1.Route {
	out := proto.Clone(r).(*pylonv1.Route)
	if s, ok := g.status[r.GetId()]; ok {
		out.Status = proto.Clone(s).(*pylonv1.RouteStatus)
	} else {
		out.Status = &pylonv1.RouteStatus{State: pylonv1.RouteState_ROUTE_STATE_PENDING}
	}
	// Found while serving, so after the last apply.
	if sb := r.GetUpstream().GetStaticBundle(); sb != nil && out.Status.State == pylonv1.RouteState_ROUTE_STATE_ACTIVE &&
		g.plane.bundles.Mismatched(r.GetProjectId(), sb) {
		out.Status = &pylonv1.RouteStatus{State: pylonv1.RouteState_ROUTE_STATE_FAILED, Message: "The app's bundle doesn't match its digest."}
	}
	out.Status.Certificate = g.certificateStatus(r)
	return out
}

func notFound() *Error {
	return &Error{Code: CodeNotFound, Message: "No such route."}
}

// cloneInput copies the caller's route without its output-only fields.
func cloneInput(in *pylonv1.Route) *pylonv1.Route {
	r := proto.Clone(in).(*pylonv1.Route)
	if r == nil {
		r = &pylonv1.Route{}
	}
	r.Id, r.Status, r.Revision, r.CreatedAt, r.UpdatedAt = "", nil, 0, nil, nil
	return r
}

func record(r *pylonv1.Route) (domain.RouteRecord, error) {
	body, err := protojson.Marshal(r)
	if err != nil {
		return domain.RouteRecord{}, fmt.Errorf("encode route: %w", err)
	}
	return domain.RouteRecord{
		ID:         r.GetId(),
		ProjectID:  r.GetProjectId(),
		EndpointID: r.GetUpstream().GetServiceEndpoint().GetEndpointId(),
		Body:       body,
		CreatedAt:  r.GetCreatedAt().AsTime(),
	}, nil
}

func parse(rec domain.RouteRecord) (*pylonv1.Route, error) {
	var r pylonv1.Route
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(rec.Body, &r); err != nil {
		return nil, fmt.Errorf("decode route %s: %w", rec.ID, err)
	}
	return &r, nil
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// EndpointSchemes are the endpoint URL schemes a listener protocol can send
// to: http and https endpoints for http listeners, tcp and tls for tcp and
// tls listeners, udp for udp.
func EndpointSchemes(p pylonv1.RouteProtocol) []string {
	switch {
	case isHTTP(p):
		return []string{"http", "https"}
	case p == pylonv1.RouteProtocol_ROUTE_PROTOCOL_UDP:
		return []string{"udp"}
	default:
		return []string{"tcp", "tls"}
	}
}
