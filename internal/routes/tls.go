// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/charmbracelet/log"
)

// acmeProtocol is the ALPN protocol of the tls-alpn-01 challenge (RFC 8737).
const acmeProtocol = "acme-tls/1"

// challengeKind is the listener kind of a challengeListener.
const challengeKind = "challenge"

// challengeSource returns the certificate that answers a CA's challenge for a
// host, or an error when no order waits for one.
type challengeSource func(ctx context.Context, host string) (*tls.Certificate, error)

// isChallenge reports whether a client offers only the challenge protocol, as
// a CA must.
func isChallenge(protos []string) bool { return slices.Equal(protos, []string{acmeProtocol}) }

// config returns the TLS config answering the challenge for a host.
func (c challengeSource) config(host string) (*tls.Config, error) {
	if c == nil {
		return nil, errors.New("no certificate orders")
	}
	ctx, cancel := context.WithTimeout(context.Background(), helloTimeout)
	defer cancel()
	cert, err := c(ctx, host)
	if err != nil {
		return nil, err
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{acmeProtocol}, Certificates: []tls.Certificate{*cert}}, nil
}

func serverName(h *tls.ClientHelloInfo) string {
	return strings.TrimSuffix(strings.ToLower(h.ServerName), ".")
}

// tlsConfig ends TLS for the https routes of a listener.
func (l *httpListener) tlsConfig(challenge challengeSource) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			host := serverName(h)
			if isChallenge(h.SupportedProtos) {
				return challenge.config(host)
			}
			for _, s := range *l.routes.Load() {
				if s.cert != nil && s.route.GetListener().GetMatch().GetHost() == host {
					return &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}, GetCertificate: s.cert.get}, nil
				}
			}
			if cert := l.previewCert(h, host); cert != nil {
				return &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}, Certificates: []tls.Certificate{*cert}}, nil
			}
			return nil, errors.New("no route for this host")
		},
	}
}

// previewCert returns the certificate of a ticket route that also covers the host
// of a preview, as a wildcard one does, or nil.
func (l *httpListener) previewCert(h *tls.ClientHelloInfo, host string) *tls.Certificate {
	if _, _, ok := l.previews.previewAt(host); !ok {
		return nil
	}
	for _, s := range *l.routes.Load() {
		if s.cert == nil || !isTicket(s.route) {
			continue
		}
		cert, err := s.cert.get(h)
		if err != nil || len(cert.Certificate) == 0 {
			continue
		}
		leaf := cert.Leaf
		if leaf == nil {
			leaf, err = x509.ParseCertificate(cert.Certificate[0])
		}
		if err == nil && leaf.VerifyHostname(host) == nil {
			return cert
		}
	}
	return nil
}

// challengeListener answers tls-alpn-01 challenges on an address where no
// https or tls route listens, and nothing else.
type challengeListener struct {
	ln        net.Listener
	challenge challengeSource
	stopping  atomic.Bool
}

func (l *challengeListener) start() {
	go func() {
		for {
			c, err := l.ln.Accept()
			if err != nil {
				if l.stopping.Load() || errors.Is(err, net.ErrClosed) {
					return
				}
				log.Warn("challenge accept failed", "addr", l.ln.Addr(), "err", err)
				time.Sleep(50 * time.Millisecond)
				continue
			}
			go l.handle(c)
		}
	}()
}

func (l *challengeListener) handle(c net.Conn) {
	defer c.Close()                             //nolint:errcheck // done
	c.SetDeadline(time.Now().Add(helloTimeout)) //nolint:errcheck // best effort
	tls.Server(c, &tls.Config{                  //nolint:errcheck // not a CA
		MinVersion: tls.VersionTLS12,
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			if !isChallenge(h.SupportedProtos) {
				return nil, errors.New("only for certificate challenges")
			}
			return l.challenge.config(serverName(h))
		},
	}).Handshake()
}

func (l *challengeListener) update([]*running) {}

func (l *challengeListener) stop() {
	l.stopping.Store(true)
	l.ln.Close() //nolint:errcheck // best effort
}

func (l *challengeListener) drain(context.Context) {}
