// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	combinev1 "github.com/Work-Fort/Proto/gen/go/workfort/combine/v1"
	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/Work-Fort/Proto/wire"
	"github.com/charmbracelet/log"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Pylon/internal/domain"
)

const (
	// statePrefix is reserved on every ticket route's host, like launchPrefix.
	// Below it are the calls of RuntimeAppStateService in
	// workfort/combine/v1/app_state_runtime.proto, and no others.
	statePrefix = "/.well-known/workfort/app-state/"

	// stateGrantHeader carries the grant to the app state service where the
	// body is the raw bytes of a file. Browsers never send it.
	stateGrantHeader = "Combine-App-State-Grant"

	// Limits of one snapshot.
	maxStateBytes = 32 << 20
	maxStateFiles = 256

	maxStateBody   = 16 << 10
	maxStateIndex  = 1 << 20 // ample for maxStateFiles paths of 1024 bytes
	maxStateAnswer = 1 << 20

	// Each grant may send stateBurst requests at once and stateRate a second
	// after that. A full load and a full write of maxStateFiles fit the burst.
	stateBurst = 600
	stateRate  = 10

	stateCallTimeout = 30 * time.Second
	stateFileTimeout = 5 * time.Minute
)

// Error codes of workfort/combine/v1/app_state.proto that Pylon uses itself.
const (
	stateNotFound        = "not_found"
	stateTooLarge        = "too_large"
	stateTooManyRequests = "too_many_requests"
)

var (
	stateID     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	stateSHA256 = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// AppStateService sends requests to the service that keeps app state, signed
// in as Pylon.
type AppStateService interface {
	// SendAppState sends one request below the runtime path of the service,
	// and never sends a body twice. length is the size of body, or -1 when
	// unknown. The caller closes the answer.
	SendAppState(ctx context.Context, method, path string, header http.Header, body io.Reader, length int64) (*http.Response, error)
}

// stateGateway passes the app state calls of launch pages on. A nil
// *stateGateway has no app state.
type stateGateway struct {
	service AppStateService
	limit   *grantLimiter
}

func newStateGateway(s AppStateService, now func() time.Time) *stateGateway {
	if s == nil {
		return nil
	}
	return &stateGateway{service: s, limit: &grantLimiter{now: now, buckets: map[stateKey]*bucket{}}}
}

// serveState answers the requests below statePrefix. What a request may touch
// comes from the stored session alone.
func (t *Tickets) serveState(w http.ResponseWriter, req *http.Request, r *pylonv1.Route, host string) {
	if t.state == nil {
		writeStateNotFound(w)
		return
	}
	// The handler checked the Origin of writes. Browsers leave it out of reads
	// from the same origin, but then say so in Sec-Fetch-Site.
	if !t.sameOrigin(req) && (len(req.Header.Values("Origin")) > 0 || req.Header.Get("Sec-Fetch-Site") != "same-origin") {
		writeAppError(w, http.StatusForbidden, "invalid_request", "The request came from another origin.")
		return
	}
	s, ok := t.session(w, req, r, host)
	if !ok {
		return
	}
	r, err := t.pinned(s.User, r, s.Pin)
	if err != nil {
		writeStateNotFound(w)
		return
	}
	sb := r.GetUpstream().GetStaticBundle()
	// A slot belongs to one build: after an update of the route, sessions of
	// the build before it have no state.
	if s.State.SlotID == "" || s.State.Digest == "" || s.State.Digest != sb.GetDigest() {
		writeStateNotFound(w)
		return
	}
	if wait := t.state.limit.take(stateKey{user: s.User, route: s.RouteID, state: s.State}); wait > 0 {
		seconds := int32((wait + time.Second - 1) / time.Second)
		w.Header().Set("Retry-After", strconv.Itoa(int(seconds)))
		writeAppProto(w, http.StatusTooManyRequests, &combinev1.AppStateError{
			Code: stateTooManyRequests, Message: "Too many requests. Try again later.", RetryAfterSeconds: seconds,
		})
		return
	}
	c := &stateCall{w: w, req: req, service: t.state.service, route: r.GetId(), grant: &combinev1.AppStateGrant{
		UserId: s.User,
		Build:  &combinev1.AppStateBuild{ProjectId: r.GetProjectId(), AppId: sb.GetAppId(), BundleDigest: s.State.Digest},
		SlotId: s.State.SlotID,
		Host:   host,
	}}
	c.serve()
}

// stateCall is one app state request of a launch page.
type stateCall struct {
	w       http.ResponseWriter
	req     *http.Request
	service AppStateService
	route   string
	grant   *combinev1.AppStateGrant
}

func (c *stateCall) serve() {
	rest, _ := strings.CutPrefix(c.req.URL.Path, statePrefix)
	seg := strings.Split(rest, "/")
	switch {
	case len(seg) == 1 && seg[0] == "load":
		if c.method(http.MethodPost) {
			c.load()
		}
	case len(seg) == 1 && seg[0] == "writes":
		if c.method(http.MethodPost) {
			c.begin()
		}
	case len(seg) == 3 && seg[0] == "writes" && stateID.MatchString(seg[1]) && seg[2] == "complete":
		if c.method(http.MethodPost) {
			c.complete(seg[1])
		}
	case len(seg) == 4 && seg[0] == "writes" && stateID.MatchString(seg[1]) && seg[2] == "files" && stateSHA256.MatchString(seg[3]):
		if c.method(http.MethodPut) {
			c.upload(rest)
		}
	case len(seg) == 4 && seg[0] == "snapshots" && stateID.MatchString(seg[1]) && seg[2] == "files" && stateSHA256.MatchString(seg[3]):
		if c.method(http.MethodGet) {
			c.download(rest)
		}
	default:
		writeStateNotFound(c.w)
	}
}

func (c *stateCall) method(want string) bool {
	if c.req.Method == want {
		return true
	}
	c.w.Header().Set("Allow", want)
	writeAppError(c.w, http.StatusMethodNotAllowed, "invalid_request", "Use "+want+".")
	return false
}

func (c *stateCall) load() {
	var in combinev1.LoadAppStateRequest
	if c.read(&in, maxStateBody) && c.owns(in.GetGrant()) {
		in.Grant = c.grant
		c.call("load", &in, &combinev1.LoadAppStateResponse{})
	}
}

func (c *stateCall) begin() {
	var in combinev1.BeginAppStateWriteRequest
	if !c.read(&in, maxStateIndex) || !c.ownsWrite(in.GetGrant()) {
		return
	}
	if len(in.GetFiles()) > maxStateFiles {
		c.tooLarge()
		return
	}
	var total int64
	for _, f := range in.GetFiles() {
		// Checked one by one, so that the sum can't overflow.
		if f.GetSize() > maxStateBytes || total > maxStateBytes {
			c.tooLarge()
			return
		}
		total += max(f.GetSize(), 0) // the service refuses negative sizes
	}
	if total > maxStateBytes {
		c.tooLarge()
		return
	}
	in.Grant = c.grant
	c.call("writes", &in, &combinev1.BeginAppStateWriteResponse{})
}

func (c *stateCall) complete(writeID string) {
	var in combinev1.CompleteAppStateWriteRequest
	if !c.read(&in, maxStateBody) || !c.ownsWrite(in.GetGrant()) {
		return
	}
	if in.GetWriteId() != "" && in.GetWriteId() != writeID {
		writeStateNotFound(c.w)
		return
	}
	in.Grant, in.WriteId = c.grant, writeID
	c.call("writes/"+writeID+"/complete", &in, &combinev1.CompleteAppStateWriteResponse{})
}

func (c *stateCall) upload(path string) {
	if c.req.ContentLength > maxStateBytes {
		c.tooLarge()
		return
	}
	defer c.deadline(stateFileTimeout)()
	header, ok := c.grantHeader()
	if !ok {
		return
	}
	header.Set("Content-Type", "application/octet-stream")
	body := http.MaxBytesReader(c.w, c.req.Body, maxStateBytes)
	c.send(http.MethodPut, path, header, body, c.req.ContentLength, &combinev1.UploadAppStateFileResponse{})
}

func (c *stateCall) download(path string) {
	defer c.deadline(stateFileTimeout)()
	header, ok := c.grantHeader()
	if !ok {
		return
	}
	resp, err := c.service.SendAppState(c.req.Context(), http.MethodGet, path, header, nil, 0)
	if err != nil {
		c.unreachable(err)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		c.answer(resp, nil)
		return
	}
	// Without a length, the page couldn't tell a file that was cut off.
	if resp.ContentLength < 0 || resp.ContentLength > maxStateBytes {
		c.badAnswer(resp.StatusCode)
		return
	}
	c.w.Header().Set("Content-Type", "application/octet-stream")
	c.w.Header().Set("Content-Length", strconv.FormatInt(resp.ContentLength, 10))
	c.w.WriteHeader(http.StatusOK)
	if _, err := io.Copy(c.w, resp.Body); err != nil && c.req.Context().Err() == nil {
		log.Warn("app state file was cut off", "route", c.route)
	}
}

// read decodes the JSON body, and answers the request when it can't. The parse
// error may quote the body: never log it.
func (c *stateCall) read(in proto.Message, limit int64) bool {
	defer c.deadline(stateCallTimeout)()
	body, err := io.ReadAll(http.MaxBytesReader(c.w, c.req.Body, limit))
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		c.tooLarge()
		return false
	case err != nil:
		writeAppError(c.w, http.StatusBadRequest, "invalid_request", "The request could not be read.")
		return false
	}
	if err := wire.Unmarshal(body, in); err != nil {
		writeAppError(c.w, http.StatusBadRequest, "invalid_request", "The request is not valid JSON.")
		return false
	}
	return true
}

// owns refuses a request that names anything but the session's own grant. The
// page may leave out the grant, or any part of it; see ownsWrite for writes.
func (c *stateCall) owns(named *combinev1.AppStateGrant) bool {
	same := func(named, own string) bool { return named == "" || named == own }
	b, own := named.GetBuild(), c.grant.GetBuild()
	if same(named.GetUserId(), c.grant.GetUserId()) && same(named.GetSlotId(), c.grant.GetSlotId()) &&
		same(named.GetHost(), c.grant.GetHost()) && same(b.GetProjectId(), own.GetProjectId()) &&
		same(b.GetAppId(), own.GetAppId()) && same(b.GetBundleDigest(), own.GetBundleDigest()) {
		return true
	}
	writeStateNotFound(c.w)
	return false
}

// ownsWrite is owns for a write, which must name the slot. All tabs share the
// session, so a tab whose slot another launch has replaced would otherwise
// write into the new one. Uploads belong to a write that was begun this way.
func (c *stateCall) ownsWrite(named *combinev1.AppStateGrant) bool {
	if named.GetSlotId() == "" {
		writeStateNotFound(c.w)
		return false
	}
	return c.owns(named)
}

// grantHeader returns the headers of a file request.
func (c *stateCall) grantHeader() (http.Header, bool) {
	grant, err := wire.Marshal(c.grant)
	if err != nil {
		c.internal(err)
		return nil, false
	}
	return http.Header{stateGrantHeader: {base64.RawURLEncoding.EncodeToString(grant)}}, true
}

// call sends a JSON request; out is the type of its answer.
func (c *stateCall) call(path string, in, out proto.Message) {
	body, err := wire.Marshal(in)
	if err != nil {
		c.internal(err)
		return
	}
	defer c.deadline(stateCallTimeout)()
	header := http.Header{"Content-Type": {"application/json"}}
	c.send(http.MethodPost, path, header, bytes.NewReader(body), int64(len(body)), out)
}

func (c *stateCall) send(method, path string, header http.Header, body io.Reader, length int64, out proto.Message) {
	// The service checks it against the host of the grant.
	header.Set("Origin", c.req.Header.Get("Origin"))
	resp, err := c.service.SendAppState(c.req.Context(), method, path, header, body, length)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			c.tooLarge()
			return
		}
		c.unreachable(err)
		return
	}
	defer resp.Body.Close()
	c.answer(resp, out)
}

// answer passes on the service's typed answers byte by byte. Anything else,
// and refusals that are about Pylon itself, stay here.
func (c *stateCall) answer(resp *http.Response, out proto.Message) {
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxStateAnswer+1))
	if err != nil {
		c.unreachable(errors.New("the answer was cut off"))
		return
	}
	switch status := resp.StatusCode; {
	case len(body) > maxStateAnswer:
		c.badAnswer(status)
		return
	case status == http.StatusOK && out != nil:
		if wire.Unmarshal(body, out) != nil {
			c.badAnswer(status)
			return
		}
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		log.Error("the app state service refuses Pylon; check the rights of Pylon's identity there", "route", c.route, "status", status)
		writeStateUnreachable(c.w)
		return
	case status >= 400 && status < 500, status == http.StatusServiceUnavailable, status == http.StatusInsufficientStorage:
		var refused combinev1.AppStateError
		if wire.Unmarshal(body, &refused) != nil || refused.GetCode() == "" {
			c.badAnswer(status)
			return
		}
	default:
		c.badAnswer(status)
		return
	}
	if after := resp.Header.Get("Retry-After"); after != "" {
		c.w.Header().Set("Retry-After", after)
	}
	c.w.Header().Set("Content-Type", "application/json")
	c.w.WriteHeader(resp.StatusCode)
	c.w.Write(body) //nolint:errcheck // client went away
}

// deadline ends the request, and the reads and writes of a stalled browser,
// after d. The caller calls the function it returns when done.
func (c *stateCall) deadline(d time.Duration) func() {
	ctx, cancel := context.WithTimeout(c.req.Context(), d)
	req := c.req
	c.req = req.WithContext(ctx)
	rc, end := http.NewResponseController(c.w), time.Now().Add(d)
	rc.SetReadDeadline(end)  //nolint:errcheck // best effort
	rc.SetWriteDeadline(end) //nolint:errcheck // best effort
	return func() {
		cancel()
		c.req = req
		// A route that stopped being served has ended the connection for good.
		if req.Context().Err() == nil {
			rc.SetWriteDeadline(time.Time{}) //nolint:errcheck // best effort
		}
	}
}

func (c *stateCall) tooLarge() {
	writeAppProto(c.w, http.StatusRequestEntityTooLarge, &combinev1.AppStateError{
		Code: stateTooLarge, Message: "App state may have at most 256 files and 32 MiB.",
	})
}

func (c *stateCall) unreachable(err error) {
	if c.req.Context().Err() == nil {
		log.Warn("app state service can't be reached", "route", c.route, "err", err)
	}
	writeStateUnreachable(c.w)
}

func (c *stateCall) badAnswer(status int) {
	log.Error("unexpected answer from the app state service", "route", c.route, "status", status)
	writeStateUnreachable(c.w)
}

func (c *stateCall) internal(err error) {
	log.Error("encode app state request", "route", c.route, "err", err)
	writeAppError(c.w, http.StatusInternalServerError, "internal", "The app state could not be reached.")
}

func writeStateNotFound(w http.ResponseWriter) {
	writeAppProto(w, http.StatusNotFound, &combinev1.AppStateError{Code: stateNotFound, Message: "There is no such app state."})
}

func writeStateUnreachable(w http.ResponseWriter) {
	writeAppError(w, http.StatusBadGateway, "upstream_unreachable", "App state can't be loaded or stored right now. Try again later.")
}

// stateKey is what a grant is for. Opening the app again doesn't change it.
type stateKey struct {
	user, route string
	state       domain.AppStateRef
}

type bucket struct {
	tokens float64
	at     time.Time
}

// grantLimiter limits the requests of each grant with a token bucket.
type grantLimiter struct {
	now func() time.Time

	mu      sync.Mutex
	buckets map[stateKey]*bucket
	pruned  time.Time
}

// take counts a request and returns 0, or how long to wait when there were too
// many. Refused requests don't count.
func (l *grantLimiter) take(k stateKey) time.Duration {
	const full = stateBurst / stateRate * time.Second // time to fill a bucket
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if now.Sub(l.pruned) >= full {
		for k, b := range l.buckets {
			if now.Sub(b.at) >= full {
				delete(l.buckets, k)
			}
		}
		l.pruned = now
	}
	b := l.buckets[k]
	if b == nil {
		b = &bucket{tokens: stateBurst, at: now}
		l.buckets[k] = b
	}
	b.tokens = min(stateBurst, b.tokens+max(now.Sub(b.at).Seconds(), 0)*stateRate)
	b.at = now
	if b.tokens < 1 {
		return max(time.Duration((1-b.tokens)/stateRate*float64(time.Second)), 1)
	}
	b.tokens--
	return 0
}
