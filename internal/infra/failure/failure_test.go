// SPDX-License-Identifier: Apache-2.0
package failure

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"testing"
)

func TestClass(t *testing.T) {
	plain := errors.New("dial https://secret.example")
	for want, err := range map[string]error{
		"":                               nil,
		"unreachable":                    plain,
		"timeout":                        fmt.Errorf("x: %w", context.DeadlineExceeded),
		"server certificate not trusted": fmt.Errorf("x: %w", &tls.CertificateVerificationError{Err: plain}),
		"TLS connection refused":         fmt.Errorf("x: %w", &net.OpError{Op: "remote error", Err: plain}),
		"status 502":                     fmt.Errorf("x: %w", As(Status(502), plain)),
	} {
		if got := Class(err); got != want {
			t.Errorf("Class(%v) = %q, want %q", err, got, want)
		}
	}
	if err := As(Malformed, plain); err.Error() != plain.Error() || !errors.Is(err, plain) {
		t.Errorf("As changed the error: %v", err)
	}
}
