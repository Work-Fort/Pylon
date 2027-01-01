// SPDX-License-Identifier: Apache-2.0

// Package embed runs Pylon inside another Go program, such as one that holds
// all services of a fort. It is assembled by the same code as the pylon daemon.
//
// The program owns the listeners, the signals and the process. A Module binds no
// port for its own API; only routes that are stored in its database listen, on
// the addresses they name. It changes no state that the process shares, such as
// the default logger, and several Modules can run next to each other.
package embed

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"

	"github.com/Work-Fort/Pylon/cmd/assembly"
)

// Module is a running Pylon.
type Module struct {
	pylon *assembly.Pylon
}

// Start starts a Pylon and returns once its handlers can serve. The services are
// probed from then on, so the first listing may come before the first probe.
//
// The work in the background ends with ctx, which must therefore last as long as
// the Module and not only for the start. Call Close also after ctx ended. After
// an error there is nothing to close.
func Start(ctx context.Context, cfg Config) (*Module, error) {
	opts, err := cfg.options()
	if err != nil {
		return nil, fmt.Errorf("pylon: %w", err)
	}
	p, err := assembly.New(ctx, opts)
	if err != nil {
		return nil, fmt.Errorf("pylon: %w", err)
	}
	p.StartPolling()
	return &Module{pylon: p}, nil
}

// Name returns "pylon".
func (m *Module) Name() string { return "pylon" }

// Prefix returns "/pylon", the path to serve Handler under. The handlers expect
// requests without it: use http.StripPrefix.
func (m *Module) Prefix() string { return "/pylon" }

// Handler returns Pylon's API, which asks for a bearer token.
func (m *Module) Handler() http.Handler { return m.pylon.Server.Handler }

// MetricsHandler returns the Prometheus metrics of this Module only. It asks for
// no authentication, so serve it at a loopback or VPN-only address.
func (m *Module) MetricsHandler() http.Handler { return m.pylon.Guard(m.pylon.Metrics.Handler()) }

// MTLSHandler returns Pylon's API for callers with a client certificate, or nil
// without Config.MTLS. Serve it only on connections with MTLSTLSConfig.
func (m *Module) MTLSHandler() http.Handler {
	if m.pylon.MTLSServer == nil {
		return nil
	}
	return m.pylon.MTLSServer.Handler
}

// MTLSTLSConfig returns what verifies the client certificates for MTLSHandler,
// or nil without Config.MTLS.
func (m *Module) MTLSTLSConfig() *tls.Config {
	if m.pylon.MTLSServer == nil {
		return nil
	}
	return m.pylon.MTLSServer.TLSConfig.Clone()
}

// Close ends the work in the background, waits for it and closes the database.
// Stop serving the handlers first. If ctx ends earlier, Close returns its error
// while the rest goes on, and calling it again waits again. Calling it again
// after it succeeded does nothing.
func (m *Module) Close(ctx context.Context) error { return m.pylon.Close(ctx) }
