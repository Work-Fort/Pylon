// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"context"
	"crypto/tls"
	"fmt"
	"slices"
	"strings"
	"time"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/Work-Fort/Pylon/internal/domain"
)

const (
	hostField       = "route.listener.match.host"
	certSourceField = "route.listener.certificate.source"

	// publicNameWindow is the time over which new public names are counted.
	publicNameWindow = 7 * 24 * time.Hour
)

// IssuedCertificates gets, renews and holds the certificates of routes with a
// Listener.certificate.
type IssuedCertificates interface {
	// Want sets the hosts to have certificates for.
	Want(names []domain.CertificateName)
	// Certificate returns the certificate of a host, from memory.
	Certificate(host string) (*tls.Certificate, error)
	State(host, source string) domain.CertificateState
	// Challenge returns the certificate that answers a tls-alpn-01 challenge
	// of an open order for the host.
	Challenge(ctx context.Context, host string) (*tls.Certificate, error)
}

// IsHostSuffix reports whether s can be granted: a host name, without a
// leading dot.
func IsHostSuffix(s string) bool { return hostName.MatchString(s) && len(s) <= 253 }

// terminates reports whether Pylon ends TLS for a listener.
func terminates(l *pylonv1.Listener) bool {
	return l.GetProtocol() == pylonv1.RouteProtocol_ROUTE_PROTOCOL_HTTPS ||
		l.GetProtocol() == pylonv1.RouteProtocol_ROUTE_PROTOCOL_TLS && l.GetTlsMode() == pylonv1.TlsMode_TLS_MODE_TERMINATE
}

func underSuffix(host, suffix string) bool {
	return host == suffix || strings.HasSuffix(host, "."+suffix)
}

// nameRules says which host names projects may use, and with which
// certificates.
type nameRules struct {
	internal []string
	grants   []domain.HostGrant
}

func (g *Registry) nameRules(ctx context.Context) (nameRules, error) {
	var n nameRules
	var err error
	if n.internal, err = g.store.ListInternalSuffixes(ctx); err != nil {
		return nameRules{}, err
	}
	n.grants, err = g.store.ListHostGrants(ctx)
	return n, err
}

// check returns name_not_allowed when the project of an https or tls route may
// not use its host name, or not with a certificate from that source.
//
// Plain http routes aren't checked yet: the ones that exist have no grants.
func (n nameRules) check(r *pylonv1.Route) *Error {
	l := r.GetListener()
	switch l.GetProtocol() {
	case pylonv1.RouteProtocol_ROUTE_PROTOCOL_HTTPS, pylonv1.RouteProtocol_ROUTE_PROTOCOL_TLS:
	default:
		return nil
	}
	host := l.GetMatch().GetHost()
	refuse := func(field, format string, args ...any) *Error {
		return &Error{Code: CodeNameNotAllowed, Message: fmt.Sprintf(format, args...), Field: field}
	}
	granted, public := false, false
	for _, g := range n.grants {
		if g.ProjectID == r.GetProjectId() && underSuffix(host, g.Suffix) {
			granted, public = true, public || g.Public
		}
	}
	if !granted {
		return refuse(hostField, "This project may not use the host name %s.", host)
	}
	internal := slices.ContainsFunc(n.internal, func(s string) bool { return underSuffix(host, s) })
	switch l.GetCertificate().GetSource() {
	case domain.CertificateInternal:
		if !internal {
			return refuse(certSourceField, "%s isn't an internal name, so the internal certificate authority can't certify it.", host)
		}
	case domain.CertificatePublic:
		switch {
		case internal:
			return refuse(certSourceField, "%s is an internal name. Public certificate authorities publish every name they certify, so it can't have a public certificate.", host)
		case !public:
			return refuse(certSourceField, "This project may not use public certificates for %s.", host)
		}
	}
	return nil
}

// sameSource refuses a certificate source that differs from the project's
// other routes on the host, which share one certificate.
func sameSource(r *pylonv1.Route, others []*pylonv1.Route) *Error {
	src := r.GetListener().GetCertificate().GetSource()
	if src == "" {
		return nil
	}
	for _, o := range others {
		ol := o.GetListener()
		if s := ol.GetCertificate().GetSource(); o.GetId() != r.GetId() && s != "" && s != src &&
			ol.GetMatch().GetHost() == r.GetListener().GetMatch().GetHost() {
			return invalid(certSourceField, "Route %s on the same host has a certificate from source %s, and both share it.", o.GetId(), s)
		}
	}
	return nil
}

// takePublicName counts a new public name against the project's limit, and
// refuses it while public certificates are turned off. Routes stored before
// that keep their certificate as long as it is valid.
func (g *Registry) takePublicName(ctx context.Context, r *pylonv1.Route) error {
	if r.GetListener().GetCertificate().GetSource() != domain.CertificatePublic {
		return nil
	}
	s, err := g.store.GetCertificateSettings(ctx)
	if err != nil {
		return err
	}
	if !s.PublicEnabled {
		return &Error{Code: CodeNameNotAllowed, Message: "Public certificates are turned off on this Pylon.", Field: certSourceField}
	}
	now := g.now()
	oldest, ok, err := g.store.TakePublicName(ctx, r.GetProjectId(), r.GetListener().GetMatch().GetHost(), s.PublicNamesPerWeek, now.Add(-publicNameWindow), now)
	if err != nil || ok {
		return err
	}
	msg := "This project may not take new public certificate names."
	if s.PublicNamesPerWeek > 0 {
		msg = fmt.Sprintf("This project has taken its %d new public certificate names of the week. It can take another one after %s.",
			s.PublicNamesPerWeek, oldest.Add(publicNameWindow).Format(time.RFC3339))
	}
	return &Error{Code: CodeNameQuotaExceeded, Message: msg, Field: hostField}
}

// certificateStatus is the certificate part of a route's status, or nil for a
// route without a Listener.certificate.
func (g *Registry) certificateStatus(r *pylonv1.Route) *pylonv1.CertificateStatus {
	src := r.GetListener().GetCertificate().GetSource()
	if src == "" {
		return nil
	}
	out := &pylonv1.CertificateStatus{Source: src}
	if g.issued == nil {
		return out
	}
	st := g.issued.State(r.GetListener().GetMatch().GetHost(), src)
	out.Source, out.LastError = st.Source, st.LastError
	if !st.NotAfter.IsZero() {
		out.NotAfter = timestamppb.New(st.NotAfter)
	}
	return out
}

// routeCertificate returns the certificate a terminating route serves, or the
// status of a route that has to wait for one.
func (g *Registry) routeCertificate(l *pylonv1.Listener) (*routeCert, *pylonv1.RouteStatus) {
	host, src := l.GetMatch().GetHost(), l.GetCertificate().GetSource()
	source := g.certs // a route from before Listener.certificate existed
	if src != "" {
		source = nil
		if g.issued != nil {
			source = g.issued.Certificate
		}
	}
	cert, err := newRouteCert(host, source)
	if err == nil {
		return cert, nil
	}
	st := &pylonv1.RouteStatus{State: pylonv1.RouteState_ROUTE_STATE_PENDING, Message: "Waiting for a certificate for " + host + "."}
	switch {
	case src != "" && g.issued == nil:
		st.Message = "This Pylon isn't set up to get certificates."
	case src != "":
		if cs := g.issued.State(host, src); cs.Denied {
			st.State, st.Message = pylonv1.RouteState_ROUTE_STATE_FAILED, cs.LastError
		}
	}
	return nil, st
}

// certificateNames collects the hosts that need certificates.
type certificateNames []domain.CertificateName

func (n *certificateNames) add(r *pylonv1.Route) {
	host, src := r.GetListener().GetMatch().GetHost(), r.GetListener().GetCertificate().GetSource()
	ref := domain.RouteRef{ID: r.GetId(), ProjectID: r.GetProjectId()}
	for i := range *n {
		if (*n)[i].Host == host {
			(*n)[i].Routes = append((*n)[i].Routes, ref)
			return
		}
	}
	*n = append(*n, domain.CertificateName{Host: host, Source: src, Routes: []domain.RouteRef{ref}})
}

// Refresh applies the stored routes again, after certificates or the rules for
// host names changed.
func (g *Registry) Refresh(ctx context.Context) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.reload(ctx)
}
