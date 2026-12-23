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

// Endpoint is a running service an operator registered for one project.
// Routes of that project may name it; nothing else may supply an address.
type Endpoint struct {
	ID        string    `json:"id"`
	ProjectID string    `json:"project_id"`
	URL       string    `json:"url"`
	CreatedAt time.Time `json:"created_at"`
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
