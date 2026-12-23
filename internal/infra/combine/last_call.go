// SPDX-License-Identifier: Apache-2.0
package combine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/failure"
)

// lastCall keeps the result of the call to Combine that ended last.
type lastCall struct {
	mu     sync.Mutex
	status domain.CallStatus
}

// record notes the result of a call. Combine refusing a user is a success, and
// a call that the browser gave up says nothing about Combine.
func (l *lastCall) record(ctx context.Context, err error) {
	if errors.Is(err, domain.ErrNoAppAccess) {
		err = nil
	}
	if err != nil && errors.Is(ctx.Err(), context.Canceled) {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.status = domain.CallStatus{At: time.Now(), Failure: failure.Class(err)}
}

// LastCall reports the result of the most recent call. It makes none.
func (c *Client) LastCall() domain.CallStatus {
	c.last.mu.Lock()
	defer c.last.mu.Unlock()
	return c.last.status
}

// stateStatusError is the error for an app state answer that means Combine
// doesn't work for Pylon. Other refusals, among them a full store (507), are
// about the request of the app.
func stateStatusError(code int) error {
	switch {
	case code == http.StatusUnauthorized, code == http.StatusForbidden,
		code >= 300 && code < 400,
		code >= 500 && code != http.StatusInsufficientStorage:
		return failure.As(failure.Status(code), fmt.Errorf("combine returned status %d", code))
	}
	return nil
}

// sentBody is a request body that comes from the browser. It tells a browser
// that fails or stalls from a Combine that does.
type sentBody struct {
	io.Reader
	reading, failed atomic.Bool
}

func (b *sentBody) Read(p []byte) (int, error) {
	b.reading.Store(true)
	defer b.reading.Store(false)
	n, err := b.Reader.Read(p)
	if err != nil && err != io.EOF {
		b.failed.Store(true)
	}
	return n, err
}

// Close implements io.Closer.
func (b *sentBody) Close() error {
	if c, ok := b.Reader.(io.Closer); ok {
		return c.Close()
	}
	return nil
}

// atFault reports whether a call failed because of its body: reading it failed,
// or was still going on when the time was up.
func (b *sentBody) atFault(ctx context.Context) bool {
	return b != nil && (b.failed.Load() || (ctx.Err() != nil && b.reading.Load()))
}
