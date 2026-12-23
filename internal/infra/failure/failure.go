// SPDX-License-Identifier: Apache-2.0

// Package failure names why a call to another service failed, in words that are
// safe to show without authentication: never an address, a path or a detail.
package failure

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
)

// Classes of errors that can't be told from the error's type.
const (
	Certificate = "certificate files unusable"
	Malformed   = "malformed response"
)

// Status is the class of an unexpected HTTP status.
func Status(code int) string { return fmt.Sprintf("status %d", code) }

type classed struct {
	error
	class string
}

func (c classed) Unwrap() error { return c.error }

// As gives err a class. The error text stays the same.
func As(class string, err error) error { return classed{err, class} }

// Class returns the class of a failed call, or "" for nil.
func Class(err error) string {
	var (
		c         classed
		untrusted *tls.CertificateVerificationError
		timeout   net.Error
		op        *net.OpError
	)
	switch {
	case err == nil:
		return ""
	case errors.As(err, &c):
		return c.class
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
		return "timeout"
	case errors.As(err, &untrusted):
		return "server certificate not trusted"
	case errors.As(err, &op) && op.Op == "remote error":
		// A TLS alert, such as for a client certificate it doesn't accept.
		return "TLS connection refused"
	default:
		return "unreachable"
	}
}
