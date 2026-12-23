// SPDX-License-Identifier: Apache-2.0

// Package combine reads web bundle builds from Combine, and loads and writes
// app state there, on behalf of signed-in users. Combine decides on every
// request whether the user may open the build.
package combine

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	combinev1 "github.com/Work-Fort/Proto/gen/go/workfort/combine/v1"
	"github.com/Work-Fort/Proto/wire"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/failure"
)

const (
	// bundlePath is the base path of the workfort.combine.v1.web-bundle
	// capability.
	bundlePath = "/api/v1/bundles"
	// statePath is the base path of RuntimeAppStateService in
	// workfort/combine/v1/app_state_runtime.proto.
	statePath = "/combine/v1/app-state/runtime/"
	// subjectHeader names the user a build is read for.
	subjectHeader = "X-WorkFort-User-Subject"

	manifestTimeout = 15 * time.Second
	headerTimeout   = 30 * time.Second
	pingTimeout     = 15 * time.Second
	maxManifest     = 4 << 20 // Combine allows 256 files
	maxPath         = 1024
)

var (
	validID     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	validDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

	// contentHeaders are the only headers of Combine that reach the browser.
	contentHeaders = []string{"Content-Type", "Content-Length", "Content-Range", "Accept-Ranges", "Etag"}
)

// Config locates Combine.
type Config struct {
	// URL is https, or with an APIKey also http: a single-host install reaches
	// Combine over its container network, without certificates.
	URL  string
	Auth Auth
	// CACertFile is optional and adds to the system roots.
	CACertFile string
}

// Client reads builds and passes app state requests on.
type Client struct {
	base  string // of bundles
	state string // of app state
	auth  Auth
	rt    http.RoundTripper
	last  lastCall
}

var (
	_ domain.AppAccess = (*Client)(nil)
	_ domain.AppFiles  = (*Client)(nil)
)

// New validates cfg. It doesn't contact Combine.
func New(cfg Config) (*Client, error) {
	u, err := url.Parse(cfg.URL)
	_, byKey := cfg.Auth.(APIKey)
	if err != nil || (u.Scheme != "https" && (u.Scheme != "http" || !byKey)) || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("combine URL must be a plain https:// URL")
	}
	if cfg.Auth == nil {
		return nil, errors.New("a way to sign in to combine is required")
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if err := cfg.Auth.ConfigureTLS(tlsCfg); err != nil {
		return nil, err
	}
	if cfg.CACertFile != "" {
		pem, err := os.ReadFile(cfg.CACertFile)
		if err != nil {
			return nil, fmt.Errorf("read combine CA certificate: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("combine CA certificate file has no PEM certificates")
		}
		tlsCfg.RootCAs = pool
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = tlsCfg
	if byKey {
		// Never hand the key to a proxy of the environment.
		tr.Proxy = nil
	}
	tr.ResponseHeaderTimeout = headerTimeout
	tr.MaxIdleConnsPerHost = 32
	// Compressed answers would break ranges, lengths and ETags.
	tr.DisableCompression = true
	// Notice a dead connection that many downloads share.
	tr.HTTP2 = &http.HTTP2Config{SendPingTimeout: pingTimeout, PingTimeout: pingTimeout}
	root := strings.TrimRight(cfg.URL, "/")
	return &Client{base: root + bundlePath, state: root + statePath, auth: cfg.Auth, rt: tr}, nil
}

// CheckApp implements domain.AppAccess: it asks for the build's manifest with
// the user's ID. Combine answers alike for no access and no such build, so it
// never returns domain.ErrBuildNotAvailable.
func (c *Client) CheckApp(ctx context.Context, user string, build domain.AppBuild) (domain.AppInfo, error) {
	ctx, cancel := context.WithTimeout(ctx, manifestTimeout)
	defer cancel()
	resp, err := c.get(ctx, http.MethodGet, "manifests", user, build, "", nil)
	if err != nil {
		return domain.AppInfo{}, err
	}
	defer resp.Body.Close()
	info, err := readManifest(resp)
	c.last.record(ctx, err)
	return info, err
}

func readManifest(resp *http.Response) (domain.AppInfo, error) {
	if resp.StatusCode != http.StatusOK {
		return domain.AppInfo{}, statusError(resp)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxManifest+1))
	if err != nil {
		return domain.AppInfo{}, unreachable("read combine manifest: %w", err)
	}
	if len(body) > maxManifest {
		return domain.AppInfo{}, failure.As(failure.Malformed, fmt.Errorf("combine manifest exceeds %d bytes", maxManifest))
	}
	var m combinev1.WebBundleManifest
	if err := wire.Unmarshal(body, &m); err != nil {
		return domain.AppInfo{}, failure.As(failure.Malformed, fmt.Errorf("malformed combine manifest: %w", err))
	}
	launch := m.GetLaunch()
	if launch.GetEntryPoint() == "" {
		return domain.AppInfo{}, failure.As(failure.Malformed, errors.New("malformed combine manifest: missing entry_point"))
	}
	info := domain.AppInfo{EntryPoint: launch.GetEntryPoint(), Title: launch.GetTitle()}
	for _, ctl := range launch.GetControls() {
		info.Controls = append(info.Controls, domain.AppControl{Input: ctl.GetInput(), Action: ctl.GetAction()})
	}
	return info, nil
}

// OpenAppFile implements domain.AppFiles.
func (c *Client) OpenAppFile(ctx context.Context, req domain.AppFileRequest) (*domain.AppFile, error) {
	if !validPath(req.Path) {
		return nil, domain.ErrNoAppAccess
	}
	method := http.MethodGet
	if req.Head {
		method = http.MethodHead
	}
	conditions := http.Header{}
	for name, v := range map[string]string{"Range": req.Range, "If-Range": req.IfRange, "If-None-Match": req.IfNoneMatch} {
		if v != "" {
			conditions.Set(name, v)
		}
	}
	resp, err := c.get(ctx, method, "files", req.User, req.Build, req.Path, conditions)
	if err != nil {
		return nil, err
	}
	switch resp.StatusCode {
	case http.StatusOK, http.StatusPartialContent, http.StatusNotModified, http.StatusRequestedRangeNotSatisfiable:
	default:
		defer resp.Body.Close()
		err := statusError(resp)
		c.last.record(ctx, err)
		return nil, err
	}
	c.last.record(ctx, nil)
	out := &domain.AppFile{Status: resp.StatusCode, Header: http.Header{}, Body: resp.Body}
	for _, name := range contentHeaders {
		if v := resp.Header.Get(name); v != "" {
			out.Header.Set(name, v)
		}
	}
	return out, nil
}

// get sends one request for a build. Nothing of the browser's request is in it
// but the path of the file and the conditions.
func (c *Client) get(ctx context.Context, method, kind, user string, b domain.AppBuild, file string, conditions http.Header) (*http.Response, error) {
	// A header value is trimmed on its way, which would name another user.
	if user == "" || strings.TrimSpace(user) != user {
		return nil, domain.ErrNoAppAccess
	}
	// These rules also keep an ID from changing the path of the request.
	if !validID.MatchString(b.ProjectID) || !validID.MatchString(b.AppID) || !validDigest.MatchString(b.Digest) {
		return nil, domain.ErrNoAppAccess
	}
	target := strings.Join([]string{c.base, kind, b.ProjectID, b.AppID, b.Digest}, "/")
	if file != "" {
		for seg := range strings.SplitSeq(file, "/") {
			target += "/" + url.PathEscape(seg)
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, target, nil)
	if err != nil {
		return nil, errors.New("build combine request")
	}
	for name, v := range conditions {
		req.Header[name] = v
	}
	req.Header.Set("User-Agent", "pylon")
	req.Header.Set(subjectHeader, user)
	if err := c.auth.Authorize(req); err != nil {
		return nil, fmt.Errorf("sign in to combine: %w", err)
	}
	// Not through http.Client: a redirect must never be followed.
	resp, err := c.rt.RoundTrip(req)
	if err != nil {
		c.last.record(ctx, err)
		return nil, unreachable("request combine: %w", err)
	}
	return resp, nil
}

// SendAppState sends one app state request with the given headers, which carry
// or accompany the grant. path is below statePath and already checked. length
// is the size of body, or -1 when unknown. The caller closes the answer,
// whatever its status is.
func (c *Client) SendAppState(ctx context.Context, method, path string, header http.Header, body io.Reader, length int64) (*http.Response, error) {
	var sent *sentBody
	if length == 0 {
		body = nil
	} else if body != nil {
		sent = &sentBody{Reader: body}
		body = sent
	}
	req, err := http.NewRequestWithContext(ctx, method, c.state+path, body)
	if err != nil {
		return nil, errors.New("build combine request")
	}
	req.ContentLength = length
	// With it, the transport could send a body a second time on a new
	// connection. Only the app may repeat a write.
	req.GetBody = nil
	for name, v := range header {
		req.Header[name] = v
	}
	req.Header.Set("User-Agent", "pylon")
	if err := c.auth.Authorize(req); err != nil {
		return nil, fmt.Errorf("sign in to combine: %w", err)
	}
	resp, err := c.rt.RoundTrip(req)
	if err != nil {
		if !sent.atFault(ctx) {
			c.last.record(ctx, err)
		}
		return nil, fmt.Errorf("%w: request combine: %w", domain.ErrUnreachable, err)
	}
	c.last.record(ctx, stateStatusError(resp.StatusCode))
	return resp, nil
}

// statusError is the error for an answer that isn't the content asked for.
func statusError(resp *http.Response) error {
	switch resp.StatusCode {
	case http.StatusNotFound:
		return domain.ErrNoAppAccess
	case http.StatusForbidden:
		return failure.As(failure.Status(resp.StatusCode), unreachable("combine returned 403: grant Pylon bundle:read and bundle:act-for-user in Combine"))
	default:
		return failure.As(failure.Status(resp.StatusCode), unreachable("combine returned status %d", resp.StatusCode))
	}
}

func unreachable(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{domain.ErrUnreachable}, args...)...)
}

// validPath applies the path rules of web_bundle.proto. A path that breaks one
// can't be in any bundle.
func validPath(p string) bool {
	if p == "" || len(p) > maxPath || !utf8.ValidString(p) ||
		strings.ContainsFunc(p, func(r rune) bool { return r < 0x20 || r == 0x7f || r == '\\' }) {
		return false
	}
	for seg := range strings.SplitSeq(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}
