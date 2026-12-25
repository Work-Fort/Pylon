// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
)

func TestParseNetworkPolicies(t *testing.T) {
	p, err := parseNetworkPolicies("lab=10.1.0.0/16|127.0.0.1, office = 192.168.1.0/24")
	if err != nil {
		t.Fatal(err)
	}
	if len(p) != 2 || p[0].Name != "lab" || len(p[0].Networks) != 2 || p[1].Name != "office" || len(p[1].Networks) != 1 {
		t.Fatalf("parsed %v", p)
	}
	lab := p[0].Networks
	if !allows(lab, &net.TCPAddr{IP: net.ParseIP("127.0.0.1")}) || allows(lab, &net.TCPAddr{IP: net.ParseIP("127.0.0.2")}) {
		t.Fatal("bare address isn't a /32")
	}
	for _, bad := range []string{"lab", "=10.0.0.0/8", "lab=nope", "lab=", "a=1.2.3.4,a=1.2.3.4"} {
		if _, err := parseNetworkPolicies(bad); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
}

func wantCode(t *testing.T, err error, code string) {
	t.Helper()
	var re *Error
	if !errors.As(err, &re) || re.Code != code {
		t.Errorf("error %v, want %s", err, code)
	}
}

func TestManageNetworkPolicies(t *testing.T) {
	ctx := context.Background()
	g := New(Config{PublicURL: ownURL, Store: openStore(t)})
	t.Cleanup(g.Close)

	p, err := g.CreateNetworkPolicy(ctx, "lab", []string{"10.1.2.3/16", "127.0.0.1"}, operator)
	if err != nil {
		t.Fatal(err)
	}
	if p.Revision != 1 || p.Networks[0].String() != "10.1.0.0/16" || p.Networks[1].String() != "127.0.0.1/32" {
		t.Fatalf("created %+v", p)
	}
	_, err = g.CreateNetworkPolicy(ctx, "lab", []string{"10.0.0.0/8"}, operator)
	wantCode(t, err, CodePolicyExists)
	for name, cidrs := range map[string][]string{"": {"10.0.0.0/8"}, "a b": {"10.0.0.0/8"}, "empty": nil, "bad": {"10.0.0.0/8", "nope"}} {
		_, err = g.CreateNetworkPolicy(ctx, name, cidrs, operator)
		wantCode(t, err, CodeInvalidPolicy)
	}

	_, err = g.UpdateNetworkPolicy(ctx, "lab", []string{"10.2.0.0/16"}, 7, operator)
	wantCode(t, err, CodeStaleRevision)
	_, err = g.UpdateNetworkPolicy(ctx, "lab", nil, 1, operator)
	wantCode(t, err, CodeInvalidPolicy)
	_, err = g.UpdateNetworkPolicy(ctx, "missing", []string{"10.2.0.0/16"}, 1, operator)
	wantCode(t, err, CodeNotFound)
	if p, err = g.UpdateNetworkPolicy(ctx, "lab", []string{"10.2.0.0/16"}, 1, operator); err != nil || p.Revision != 2 {
		t.Fatalf("update: %+v %v", p, err)
	}
	if p, err = g.GetNetworkPolicy(ctx, "lab", operator); err != nil || p.Revision != 2 || p.Networks[0].String() != "10.2.0.0/16" {
		t.Fatalf("get: %+v %v", p, err)
	}

	// Members of a project aren't enough.
	member := Caller{Project: func(string) bool { return true }}
	_, _, err = g.ListNetworkPolicies(ctx, 0, "", member)
	wantCode(t, err, CodeForbidden)
	_, err = g.GetNetworkPolicy(ctx, "lab", member)
	wantCode(t, err, CodeForbidden)
	_, err = g.CreateNetworkPolicy(ctx, "x", []string{"10.0.0.0/8"}, member)
	wantCode(t, err, CodeForbidden)
	_, err = g.UpdateNetworkPolicy(ctx, "lab", []string{"10.0.0.0/8"}, 2, member)
	wantCode(t, err, CodeForbidden)
	wantCode(t, g.DeleteNetworkPolicy(ctx, "lab", member), CodeForbidden)

	if err := g.DeleteNetworkPolicy(ctx, "lab", operator); err != nil {
		t.Fatal(err)
	}
	wantCode(t, g.DeleteNetworkPolicy(ctx, "lab", operator), CodeNotFound)
	if list, _, err := g.ListNetworkPolicies(ctx, 0, "", operator); err != nil || len(list) != 0 {
		t.Fatalf("list after delete: %v %v", list, err)
	}
}

// dialFrom connects to a loopback port from a chosen loopback address.
func dialFrom(t *testing.T, network, from string, port uint32) net.Conn {
	t.Helper()
	d := net.Dialer{Timeout: 3 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}}
	if network == "udp" {
		d.LocalAddr = &net.UDPAddr{IP: net.ParseIP(from)}
	}
	c, err := d.Dial(network, net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(5 * time.Second)) //nolint:errcheck // test
	return c
}

func echoOnce(c net.Conn) error {
	if _, err := c.Write([]byte("x")); err != nil {
		return err
	}
	_, err := io.ReadFull(c, make([]byte, 1))
	return err
}

// wantClosed fails when Pylon left the connection open.
func wantClosed(t *testing.T, c net.Conn) {
	t.Helper()
	_, err := io.ReadAll(c)
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatal("a connection the policy doesn't allow stayed open")
	}
}

func routeState(t *testing.T, g *Registry, id string) pylonv1.RouteState {
	t.Helper()
	r, err := g.Get(context.Background(), id, operator)
	if err != nil {
		t.Fatal(err)
	}
	return r.GetStatus().GetState()
}

func TestPolicyChangeClosesDeniedTCPConnections(t *testing.T) {
	ctx := context.Background()
	var accepted atomic.Int32
	g, store := newRawRegistry(t)
	addEndpoint(t, store, "ep_tcp", "prj", "tcp://"+tcpBackend(t, &accepted))
	port := freePort(t)
	r := mustCreate(t, g, rawRoute(pTCP, port, "ep_tcp", "local"))

	kept, denied := dialFrom(t, "tcp", "127.0.0.1", port), dialFrom(t, "tcp", "127.0.0.2", port)
	for _, c := range []net.Conn{kept, denied} {
		if err := echoOnce(c); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := g.UpdateNetworkPolicy(ctx, "local", []string{"127.0.0.1"}, 1, operator); err != nil {
		t.Fatal(err)
	}
	wantClosed(t, denied)
	if err := echoOnce(kept); err != nil {
		t.Fatalf("a connection the policy still allows was closed: %v", err)
	}
	wantClosed(t, dialFrom(t, "tcp", "127.0.0.2", port))
	if n := accepted.Load(); n != 2 {
		t.Errorf("backend connections: %d, want 2", n)
	}

	// Without the policy the route fails; it serves again once it's back.
	if err := g.DeleteNetworkPolicy(ctx, "local", operator); err != nil {
		t.Fatal(err)
	}
	wantClosed(t, kept)
	if s := routeState(t, g, r.GetId()); s != pylonv1.RouteState_ROUTE_STATE_FAILED {
		t.Errorf("route without its policy: %v", s)
	}
	if _, err := g.CreateNetworkPolicy(ctx, "local", []string{"127.0.0.0/8"}, operator); err != nil {
		t.Fatal(err)
	}
	if s := routeState(t, g, r.GetId()); s != pylonv1.RouteState_ROUTE_STATE_ACTIVE {
		t.Errorf("route with its policy back: %v", s)
	}
	if err := echoOnce(dialFrom(t, "tcp", "127.0.0.2", port)); err != nil {
		t.Errorf("connection after the policy came back: %v", err)
	}
}

func TestPolicyChangeClosesDeniedUDPFlows(t *testing.T) {
	var got atomic.Int32
	g, store := newRawRegistry(t)
	addEndpoint(t, store, "ep_udp", "prj", "udp://"+udpBackend(t, &got))
	port := freeUDPPort(t)
	mustCreate(t, g, rawRoute(pUDP, port, "ep_udp", "local"))

	kept, denied := dialFrom(t, "udp", "127.0.0.1", port), dialFrom(t, "udp", "127.0.0.2", port)
	send := func(c net.Conn) error {
		if _, err := c.Write([]byte("x")); err != nil {
			return err
		}
		_, err := c.Read(make([]byte, 64))
		return err
	}
	for _, c := range []net.Conn{kept, denied} {
		if err := send(c); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := g.UpdateNetworkPolicy(context.Background(), "local", []string{"127.0.0.1"}, 1, operator); err != nil {
		t.Fatal(err)
	}
	if n := udpListenerOf(t, g, port).flowCount(); n != 1 {
		t.Errorf("flows after the change: %d, want 1", n)
	}
	denied.Write([]byte("x")) //nolint:errcheck // dropped by Pylon
	if err := send(kept); err != nil {
		t.Errorf("a flow the policy still allows: %v", err)
	}
	if n := got.Load(); n != 3 {
		t.Errorf("backend datagrams: %d, want 3", n)
	}
}
