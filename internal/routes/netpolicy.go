// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// policyName is what a new policy may be called. It doesn't apply to policies
// imported from the flag, which allowed more.
var policyName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// ImportNetworkPolicies stores the policies of the deprecated
// --route-network-policies flag if the store never held any. It reports
// whether it did.
func ImportNetworkPolicies(ctx context.Context, store domain.RouteStore, flag string) (bool, error) {
	policies, err := parseNetworkPolicies(flag)
	if err != nil {
		return false, err
	}
	ts := time.Now().UTC()
	for i := range policies {
		policies[i].Revision, policies[i].CreatedAt, policies[i].UpdatedAt = 1, ts, ts
	}
	return store.ImportNetworkPolicies(ctx, policies)
}

// parseNetworkPolicies reads policies written as
// "ref=cidr|cidr,ref2=cidr", for example "lab=10.1.0.0/16|127.0.0.1/32".
func parseNetworkPolicies(s string) ([]domain.NetworkPolicy, error) {
	var out []domain.NetworkPolicy
	seen := map[string]bool{}
	for _, entry := range strings.Split(s, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		ref, nets, ok := strings.Cut(entry, "=")
		ref = strings.TrimSpace(ref)
		if !ok || ref == "" {
			return nil, fmt.Errorf("network policy %q must be ref=cidr|cidr", entry)
		}
		if seen[ref] {
			return nil, fmt.Errorf("network policy %q is given twice", ref)
		}
		seen[ref] = true
		var cidrs []string
		for _, n := range strings.Split(nets, "|") {
			if n = strings.TrimSpace(n); n != "" {
				cidrs = append(cidrs, n)
			}
		}
		if len(cidrs) == 0 {
			return nil, fmt.Errorf("network policy %q lists no networks", ref)
		}
		p := domain.NetworkPolicy{Name: ref}
		for _, n := range cidrs {
			network, ok := parseNetwork(n)
			if !ok {
				return nil, fmt.Errorf("network policy %q: %q is not a CIDR or IP address", ref, n)
			}
			p.Networks = append(p.Networks, network)
		}
		out = append(out, p)
	}
	return out, nil
}

// parseNetwork reads a CIDR. A bare address means that one address.
func parseNetwork(s string) (netip.Prefix, bool) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), true
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(a, a.BitLen()), true
}

// policyNetworks reads the source CIDRs of an API request. Errors name field.
func policyNetworks(field string, cidrs []string) ([]netip.Prefix, error) {
	if len(cidrs) == 0 {
		return nil, invalidPolicy(field, "A policy needs at least one source network.")
	}
	out := make([]netip.Prefix, 0, len(cidrs))
	for i, s := range cidrs {
		p, ok := parseNetwork(s)
		if !ok {
			return nil, invalidPolicy(fmt.Sprintf("%s[%d]", field, i), "This is not a CIDR or IP address.")
		}
		out = append(out, p)
	}
	return out, nil
}

func invalidPolicy(field, msg string) *Error {
	return &Error{Code: CodeInvalidPolicy, Message: msg, Field: field}
}

func errPolicyOperator() *Error {
	return &Error{Code: CodeForbidden, Message: "Only operators can manage network policies."}
}

func policyNotFound() *Error {
	return &Error{Code: CodeNotFound, Message: "No such network policy."}
}

// ListNetworkPolicies returns one page of the policies, newest first, and the
// token of the next page. Only operators may.
func (g *Registry) ListNetworkPolicies(ctx context.Context, limit uint32, pageToken string, c Caller) ([]domain.NetworkPolicy, string, error) {
	if !c.Operator {
		return nil, "", errPolicyOperator()
	}
	offset, ok := pageOffset(pageToken)
	if !ok {
		return nil, "", invalidPolicy("page_token", "page_token is not valid.")
	}
	all, err := g.store.ListNetworkPolicies(ctx)
	if err != nil {
		return nil, "", err
	}
	list, next := page(all, offset, limit)
	return list, next, nil
}

// GetNetworkPolicy returns a policy or a not_found Error. Only operators may.
func (g *Registry) GetNetworkPolicy(ctx context.Context, name string, c Caller) (domain.NetworkPolicy, error) {
	if !c.Operator {
		return domain.NetworkPolicy{}, errPolicyOperator()
	}
	p, err := g.store.GetNetworkPolicy(ctx, name)
	if errors.Is(err, domain.ErrNotFound) {
		return domain.NetworkPolicy{}, policyNotFound()
	}
	return p, err
}

// CreateNetworkPolicy stores a policy and starts the routes that were waiting
// for it. Only operators may.
func (g *Registry) CreateNetworkPolicy(ctx context.Context, name string, cidrs []string, c Caller) (domain.NetworkPolicy, error) {
	if !c.Operator {
		return domain.NetworkPolicy{}, errPolicyOperator()
	}
	if !policyName.MatchString(name) {
		return domain.NetworkPolicy{}, invalidPolicy("policy.name", "name must be 1 to 128 letters, digits, '.', '_' or '-', and start with a letter or digit.")
	}
	networks, err := policyNetworks("policy.source_cidrs", cidrs)
	if err != nil {
		return domain.NetworkPolicy{}, err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	ts := g.now()
	p := domain.NetworkPolicy{Name: name, Networks: networks, Revision: 1, CreatedAt: ts, UpdatedAt: ts}
	err = g.store.CreateNetworkPolicy(ctx, p)
	if errors.Is(err, domain.ErrConflict) {
		return domain.NetworkPolicy{}, &Error{Code: CodePolicyExists, Message: "A network policy with this name exists.", Field: "policy.name"}
	}
	if err != nil {
		return domain.NetworkPolicy{}, err
	}
	// The write committed: finish applying it even if the caller left.
	return p, g.reload(context.WithoutCancel(ctx))
}

// UpdateNetworkPolicy replaces a policy's networks. Connections they no
// longer allow are closed when it returns; the others stay. Only operators
// may.
func (g *Registry) UpdateNetworkPolicy(ctx context.Context, name string, cidrs []string, baseRevision int64, c Caller) (domain.NetworkPolicy, error) {
	if !c.Operator {
		return domain.NetworkPolicy{}, errPolicyOperator()
	}
	networks, err := policyNetworks("source_cidrs", cidrs)
	if err != nil {
		return domain.NetworkPolicy{}, err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	p, err := g.GetNetworkPolicy(ctx, name, c)
	if err != nil {
		return domain.NetworkPolicy{}, err
	}
	if baseRevision != p.Revision {
		return domain.NetworkPolicy{}, &Error{Code: CodeStaleRevision, Message: fmt.Sprintf("The network policy is at revision %d.", p.Revision), Field: "base_revision"}
	}
	p.Networks, p.Revision, p.UpdatedAt = networks, p.Revision+1, g.now()
	if err := g.store.UpdateNetworkPolicy(ctx, p); err != nil {
		return domain.NetworkPolicy{}, err
	}
	return p, g.reload(context.WithoutCancel(ctx))
}

// DeleteNetworkPolicy removes a policy. The routes naming it fail and their
// connections are closed. Only operators may.
func (g *Registry) DeleteNetworkPolicy(ctx context.Context, name string, c Caller) error {
	if !c.Operator {
		return errPolicyOperator()
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	err := g.store.DeleteNetworkPolicy(ctx, name)
	if errors.Is(err, domain.ErrNotFound) {
		return policyNotFound()
	}
	if err != nil {
		return err
	}
	return g.reload(context.WithoutCancel(ctx))
}

// networkPolicies returns the networks of every stored policy by name.
func (g *Registry) networkPolicies(ctx context.Context) (map[string][]netip.Prefix, error) {
	list, err := g.store.ListNetworkPolicies(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string][]netip.Prefix, len(list))
	for _, p := range list {
		out[p.Name] = p.Networks
	}
	return out, nil
}

// allows reports whether a client address is inside one of the networks.
func allows(networks []netip.Prefix, addr net.Addr) bool {
	var ap netip.AddrPort
	switch a := addr.(type) {
	case *net.TCPAddr:
		ap = a.AddrPort()
	case *net.UDPAddr:
		ap = a.AddrPort()
	default:
		return false
	}
	ip := ap.Addr().Unmap()
	for _, p := range networks {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}
