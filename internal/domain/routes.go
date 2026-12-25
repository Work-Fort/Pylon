// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"net/netip"
	"time"
)

// RouteRecord is a stored route. Body is the route as ProtoJSON.
type RouteRecord struct {
	ID        string
	ProjectID string
	// EndpointID is the service endpoint the route names, if any.
	EndpointID string
	Body       []byte
	CreatedAt  time.Time
}

// Sources of endpoints. Other sources may exist; the set is open.
const (
	SourceOperator = "operator" // registered by hand
	SourceNexus    = "nexus"    // endpoints of Nexus VMs
)

// EndpointState is whether the service behind an endpoint takes traffic.
type EndpointState string

// Endpoint states, as in pylon.v1.
const (
	EndpointAvailable EndpointState = "available"
	EndpointStopped   EndpointState = "stopped"
	EndpointMissing   EndpointState = "missing"
)

// RoleUI is the endpoint role of a service with a UI, which Pylon probes and
// lists in discovery.
const RoleUI = "ui"

// Endpoint is a running service registered for one project. Routes of that
// project may name it; nothing else may supply an address. Source, SourceRef
// and Name together are unique.
type Endpoint struct {
	ID        string
	ProjectID string
	// URL is <protocol>://<host>:<port>, without the host and port while the
	// address isn't known.
	URL string
	// Source owns the endpoint and SourceRef is its ID for what runs it.
	// CreateEndpoint reads an empty Source as SourceOperator, with the
	// endpoint's ID as SourceRef and Name.
	Source, SourceRef, Name string
	Roles                   []string
	State                   EndpointState // empty means available on create
	// Disabled is set by operators only, whatever the source reports.
	Disabled             bool
	Revision             int64
	CreatedAt, UpdatedAt time.Time
}

// Serving reports whether traffic may go to the endpoint.
func (e Endpoint) Serving() bool { return e.State == EndpointAvailable && !e.Disabled }

// EndpointRoute is what discovery tells about the route that serves a hosted
// service.
type EndpointRoute struct {
	ID          string
	DisplayName string // may be empty
	// URL is where clients reach the route, without a slash at the end.
	URL string
	// Ticket reports whether the project's team can launch the route.
	Ticket bool
}

// NetworkPolicy lists the source networks that may connect to the tcp, tls
// and udp routes naming it in Access.policy_ref.
type NetworkPolicy struct {
	Name      string
	Networks  []netip.Prefix
	Revision  int64
	CreatedAt time.Time
	UpdatedAt time.Time
}
