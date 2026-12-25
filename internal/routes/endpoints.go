// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/Work-Fort/Pylon/internal/domain"
)

const (
	maxEndpointRoles = 16
	// forgetMissing is how long a missing endpoint that no route names is
	// kept, in case its service returns.
	forgetMissing = 24 * time.Hour
)

var (
	sourceName   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	endpointRole = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
)

// owns reports whether the caller may write the entries of a source.
func (c Caller) owns(source string) bool {
	return source != "" && (source == c.Source || (c.Operator && source == domain.SourceOperator))
}

func (c Caller) sees(e domain.Endpoint) bool { return c.may(e.ProjectID) || c.owns(e.Source) }

func invalidEndpoint(field, format string, args ...any) *Error {
	return &Error{Code: CodeInvalidEndpoint, Message: fmt.Sprintf(format, args...), Field: field}
}

func endpointNotFound() *Error {
	return &Error{Code: CodeNotFound, Message: "No such endpoint."}
}

func errNotSource() *Error {
	return &Error{Code: CodeForbidden, Message: "Only the endpoint's source can do this."}
}

// ListEndpoints returns the endpoints the caller may see, newest first.
func (g *Registry) ListEndpoints(ctx context.Context, c Caller) ([]domain.Endpoint, error) {
	all, err := g.store.ListEndpoints(ctx)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(all, func(e domain.Endpoint) bool { return !c.sees(e) }), nil
}

// FindEndpoints returns one page of the entries that match the filters of in
// and the token of the next page.
func (g *Registry) FindEndpoints(ctx context.Context, in *pylonv1.ListEndpointsRequest, c Caller) ([]*pylonv1.EndpointEntry, string, error) {
	offset, ok := pageOffset(in.GetPageToken())
	if !ok {
		return nil, "", invalidEndpoint("page_token", "page_token is not valid.")
	}
	if in.GetSourceRef() != "" && in.GetSource() == "" {
		return nil, "", invalidEndpoint("source", "source_ref needs source.")
	}
	all, err := g.ListEndpoints(ctx, c)
	if err != nil {
		return nil, "", err
	}
	differs := func(want, got string) bool { return want != "" && want != got }
	all = slices.DeleteFunc(all, func(e domain.Endpoint) bool {
		return differs(in.GetProjectId(), e.ProjectID) || differs(in.GetSource(), e.Source) || differs(in.GetSourceRef(), e.SourceRef)
	})
	list, next := page(all, offset, in.GetLimit())
	out := make([]*pylonv1.EndpointEntry, 0, len(list))
	for _, e := range list {
		out = append(out, endpointEntry(e))
	}
	return out, next, nil
}

// GetEndpoint returns an entry, or a not_found Error, also when the caller may
// not see it.
func (g *Registry) GetEndpoint(ctx context.Context, id string, c Caller) (*pylonv1.EndpointEntry, error) {
	e, err := g.endpoint(ctx, id, c)
	if err != nil {
		return nil, err
	}
	return endpointEntry(e), nil
}

func (g *Registry) endpoint(ctx context.Context, id string, c Caller) (domain.Endpoint, error) {
	e, err := g.store.GetEndpoint(ctx, id)
	if errors.Is(err, domain.ErrNotFound) || (err == nil && !c.sees(e)) {
		return domain.Endpoint{}, endpointNotFound()
	}
	return e, err
}

// CreateEndpointEntry stores a new entry. Only the source it names may.
func (g *Registry) CreateEndpointEntry(ctx context.Context, in *pylonv1.EndpointEntry, c Caller) (*pylonv1.EndpointEntry, error) {
	if !sourceName.MatchString(in.GetSource()) {
		return nil, invalidEndpoint("endpoint.source", "source must be 1 to 64 lowercase letters, digits, '_' or '-'.")
	}
	if !c.owns(in.GetSource()) {
		return nil, errNotSource()
	}
	for _, f := range []struct{ field, value string }{
		{"source_ref", in.GetSourceRef()}, {"name", in.GetName()}, {"project_id", in.GetProjectId()},
	} {
		if f.value == "" || len(f.value) > maxIDBytes {
			return nil, invalidEndpoint("endpoint."+f.field, "%s is required, with at most %d bytes.", f.field, maxIDBytes)
		}
	}
	e := domain.Endpoint{ID: newEndpointID(), Source: in.GetSource(), SourceRef: in.GetSourceRef(), Name: in.GetName(), ProjectID: in.GetProjectId()}
	if err := setEndpoint(&e, in); err != nil {
		return nil, err
	}
	if err := g.CreateEndpoint(ctx, e, c); errors.Is(err, domain.ErrConflict) {
		return nil, &Error{Code: CodeEndpointExists, Message: "An endpoint with this source, source_ref and name exists."}
	} else if err != nil {
		return nil, err
	}
	return g.GetEndpoint(ctx, e.ID, c)
}

// CreateEndpoint stores an endpoint, by default as an operator's. Only its
// source may.
func (g *Registry) CreateEndpoint(ctx context.Context, e domain.Endpoint, c Caller) error {
	if e.Source == "" && !c.owns(domain.SourceOperator) || e.Source != "" && !c.owns(e.Source) {
		return errNotSource()
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.checkEndpoint(ctx, e, c); err != nil {
		return err
	}
	if err := checkUI(domain.Endpoint{}, e, c); err != nil {
		return err
	}
	e.CreatedAt = g.now()
	if err := g.store.CreateEndpoint(ctx, e); err != nil {
		return err
	}
	return g.endpointsChanged(ctx)
}

// UpdateEndpoint replaces the protocol, address, roles and state of an entry.
// Only its source may, and not every change without a super admin.
func (g *Registry) UpdateEndpoint(ctx context.Context, id string, in *pylonv1.EndpointEntry, baseRevision int64, c Caller) (*pylonv1.EndpointEntry, error) {
	return g.changeEndpoint(ctx, id, c, func(e *domain.Endpoint) error {
		if !c.owns(e.Source) {
			return errNotSource()
		}
		if baseRevision != e.Revision {
			return &Error{Code: CodeStaleRevision, Message: fmt.Sprintf("The endpoint is at revision %d.", e.Revision), Field: "base_revision"}
		}
		if err := g.checkEndpoint(ctx, *e, c); err != nil {
			return err
		}
		old := *e
		if err := setEndpoint(e, in); err != nil {
			return err
		}
		return checkUI(old, *e, c)
	})
}

// SetEndpointDisabled turns an endpoint of any source off or on. Only
// operators may.
func (g *Registry) SetEndpointDisabled(ctx context.Context, id string, disabled *bool, c Caller) (*pylonv1.EndpointEntry, error) {
	return g.changeEndpoint(ctx, id, c, func(e *domain.Endpoint) error {
		if !c.Operator {
			return &Error{Code: CodeForbidden, Message: "Only operators can turn endpoints off or on."}
		}
		if disabled == nil {
			return invalidEndpoint("disabled", "disabled is required.")
		}
		if e.Disabled && !*disabled {
			if err := g.checkEndpoint(ctx, *e, c); err != nil {
				return err
			}
		}
		e.Disabled = *disabled
		return nil
	})
}

func (g *Registry) changeEndpoint(ctx context.Context, id string, c Caller, change func(*domain.Endpoint) error) (*pylonv1.EndpointEntry, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	e, err := g.endpoint(ctx, id, c)
	if err != nil {
		return nil, err
	}
	if err := change(&e); err != nil {
		return nil, err
	}
	if err := g.putEndpoint(ctx, &e); err != nil {
		return nil, err
	}
	return endpointEntry(e), g.endpointsChanged(ctx)
}

// putEndpoint stores a changed endpoint as its next revision.
func (g *Registry) putEndpoint(ctx context.Context, e *domain.Endpoint) error {
	e.Revision++
	e.UpdatedAt = g.now()
	return g.store.UpdateEndpoint(ctx, *e)
}

// DeleteEndpoint removes an endpoint for good. Only its source may. Routes
// that name it stay, and answer as for any endpoint that isn't available.
func (g *Registry) DeleteEndpoint(ctx context.Context, id string, c Caller) error {
	return g.deleteEndpoint(ctx, id, c, false)
}

// DeleteUnusedEndpoint is DeleteEndpoint, but refuses with domain.ErrConflict
// while a route names the endpoint.
func (g *Registry) DeleteUnusedEndpoint(ctx context.Context, id string, c Caller) error {
	return g.deleteEndpoint(ctx, id, c, true)
}

func (g *Registry) deleteEndpoint(ctx context.Context, id string, c Caller, unused bool) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	e, err := g.endpoint(ctx, id, c)
	if err != nil {
		return err
	}
	if !c.owns(e.Source) {
		return errNotSource()
	}
	if err := g.checkEndpoint(ctx, e, c); err != nil {
		return err
	}
	if unused {
		used, err := g.usedEndpoints(ctx)
		if err != nil {
			return err
		}
		if used[id] {
			return domain.ErrConflict
		}
	}
	if err := g.store.DeleteEndpoint(ctx, id); err != nil {
		return err
	}
	return g.endpointsChanged(ctx)
}

// usedEndpoints returns the IDs of the endpoints that routes name.
func (g *Registry) usedEndpoints(ctx context.Context) (map[string]bool, error) {
	all, err := g.all(ctx)
	if err != nil {
		return nil, err
	}
	used := map[string]bool{}
	for _, r := range all {
		used[r.GetUpstream().GetServiceEndpoint().GetEndpointId()] = true
	}
	return used, nil
}

// endpointsChanged applies stored endpoints to the routes and tells the owner
// of the Registry. The caller holds mu. The write committed, so this finishes
// even if the caller of the API left.
func (g *Registry) endpointsChanged(ctx context.Context) error {
	ctx = context.WithoutCancel(ctx)
	err := g.reload(ctx)
	if g.changed != nil {
		g.changed(ctx)
	}
	return err
}

type endpointKey struct{ ref, name string }

// SyncEndpoints makes the entries of source match its report. Entries keep
// their ID when only the address, protocol, roles or state changed. Those the
// source no longer has become missing.
func (g *Registry) SyncEndpoints(ctx context.Context, source string, rep domain.EndpointReport) (err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	stored, err := g.store.ListEndpoints(ctx)
	if err != nil {
		return err
	}
	used, err := g.usedEndpoints(ctx)
	if err != nil {
		return err
	}
	changed := false
	defer func() {
		if changed {
			err = errors.Join(err, g.endpointsChanged(ctx))
		}
	}()

	reported := map[endpointKey]domain.Endpoint{}
	addresses := map[string]bool{}
	for _, e := range rep.Endpoints {
		reported[endpointKey{e.SourceRef, e.Name}] = e
		if e.State == domain.EndpointAvailable {
			addresses[e.Address()] = true
		}
	}
	for _, e := range stored {
		if e.Source != source {
			continue
		}
		key := endpointKey{e.SourceRef, e.Name}
		r, ok := reported[key]
		switch {
		case ok && r.ProjectID == e.ProjectID:
			delete(reported, key)
			if e.URL == r.URL && e.State == r.State && slices.Equal(e.Roles, r.Roles) {
				continue
			}
			e.URL, e.State, e.Roles = r.URL, r.State, r.Roles
		case ok:
			// The project of an entry never changes, so that no route of the old
			// project reaches the service. A new entry follows below.
			if err := g.store.DeleteEndpoint(ctx, e.ID); err != nil {
				return err
			}
			changed = true
			r.Disabled = e.Disabled
			reported[key] = r
			continue
		case e.State == domain.EndpointMissing:
			if rep.Complete && !used[e.ID] && !e.Disabled && g.now().Sub(e.UpdatedAt) > forgetMissing {
				if err := g.store.DeleteEndpoint(ctx, e.ID); err != nil {
					return err
				}
				changed = true
			}
			continue
		// The address of an entry nobody reports may belong to another service by
		// now.
		case rep.Complete || rep.Refs[e.SourceRef] || addresses[e.Address()]:
			e.State, e.URL = domain.EndpointMissing, e.Protocol()+"://"
		default:
			continue
		}
		if err := g.putEndpoint(ctx, &e); err != nil {
			return err
		}
		changed = true
	}
	for _, e := range reported {
		if e.ProjectID == "" {
			continue
		}
		e.ID, e.Source, e.CreatedAt = newEndpointID(), source, g.now()
		if err := g.store.CreateEndpoint(ctx, e); err != nil {
			return err
		}
		changed = true
	}
	return nil
}

func newEndpointID() string { return "ep_" + randomHex(8) }

// setEndpoint copies the fields a source may change from in to e.
func setEndpoint(e *domain.Endpoint, in *pylonv1.EndpointEntry) error {
	switch in.GetState() {
	case pylonv1.EndpointState_ENDPOINT_STATE_AVAILABLE:
		e.State = domain.EndpointAvailable
	case pylonv1.EndpointState_ENDPOINT_STATE_STOPPED:
		e.State = domain.EndpointStopped
	case pylonv1.EndpointState_ENDPOINT_STATE_MISSING:
		e.State = domain.EndpointMissing
	default:
		return invalidEndpoint("endpoint.state", "state is required.")
	}
	if _, ok := domain.EndpointURL(protoName(in.GetProtocol()), ""); !ok {
		return invalidEndpoint("endpoint.protocol", "protocol is required.")
	}
	addr := ""
	if a := in.GetAddress(); a != nil {
		if !domain.ValidHost(a.GetHost()) {
			return invalidEndpoint("endpoint.address.host", "address.host must be an IP address or a host name.")
		}
		if a.GetPort() == 0 || a.GetPort() > 65535 {
			return invalidEndpoint("endpoint.address.port", "address.port must be between 1 and 65535.")
		}
		addr = net.JoinHostPort(a.GetHost(), strconv.Itoa(int(a.GetPort())))
	} else if e.State == domain.EndpointAvailable {
		return invalidEndpoint("endpoint.address", "An available endpoint needs an address.")
	}
	if len(in.GetRoles()) > maxEndpointRoles || slices.ContainsFunc(in.GetRoles(), func(r string) bool { return !endpointRole.MatchString(r) }) {
		return invalidEndpoint("endpoint.roles", "roles takes at most %d lowercase names.", maxEndpointRoles)
	}
	e.URL = protoName(in.GetProtocol()) + "://" + addr
	e.Roles = in.GetRoles()
	return nil
}

func endpointEntry(e domain.Endpoint) *pylonv1.EndpointEntry {
	out := &pylonv1.EndpointEntry{
		EndpointId: e.ID, Source: e.Source, SourceRef: e.SourceRef, Name: e.Name, ProjectId: e.ProjectID,
		Protocol: pylonv1.RouteProtocol(pylonv1.RouteProtocol_value["ROUTE_PROTOCOL_"+strings.ToUpper(e.Protocol())]),
		Roles:    e.Roles,
		State:    pylonv1.EndpointState(pylonv1.EndpointState_value["ENDPOINT_STATE_"+strings.ToUpper(string(e.State))]),
		Disabled: e.Disabled, Revision: e.Revision,
		CreatedAt: timestamppb.New(e.CreatedAt), UpdatedAt: timestamppb.New(e.UpdatedAt),
	}
	if u, err := url.Parse(e.URL); err == nil && u.Host != "" {
		port, _ := strconv.ParseUint(u.Port(), 10, 16)
		if port == 0 {
			// Only operators' endpoints may leave the port out.
			port = map[string]uint64{"http": 80, "https": 443}[u.Scheme]
		}
		out.Address = &pylonv1.EndpointAddress{Host: u.Hostname(), Port: uint32(port)}
	}
	return out
}
