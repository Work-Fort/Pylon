// SPDX-License-Identifier: Apache-2.0
package httpprober

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/charmbracelet/log"

	commonv1 "github.com/Work-Fort/Proto/gen/go/workfort/common/v1"
	"github.com/Work-Fort/Proto/wire"
	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/tlsclient"
)

const (
	statusDegraded = 218
	statusNoUI     = 267
	// maxManifestBytes caps how much of a health response body is decoded.
	maxManifestBytes = 1 << 20
)

// Prober implements domain.Prober via HTTP.
type Prober struct {
	client *http.Client
}

// New creates a Prober with the given per-probe timeout.
func New(timeout time.Duration) *Prober {
	return &Prober{
		client: &http.Client{Timeout: timeout},
	}
}

// NewWithCACert creates a Prober that trusts system roots plus any PEM
// certificates in caCertPath (when non-empty).
func NewWithCACert(timeout time.Duration, caCertPath string) (*Prober, error) {
	client, err := tlsclient.NewHTTPClientWithCACert(timeout, caCertPath)
	if err != nil {
		return nil, err
	}
	return &Prober{client: client}, nil
}

// NewWithTransport creates a Prober that sends its requests through rt, which
// decides about connections and trust.
func NewWithTransport(timeout time.Duration, rt http.RoundTripper) *Prober {
	return &Prober{client: &http.Client{Timeout: timeout, Transport: rt}}
}

// WithoutRedirects returns a Prober that takes a redirect as the answer. It is
// for services that must not choose where else Pylon sends requests.
func (p *Prober) WithoutRedirects() *Prober {
	c := *p.client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Prober{client: &c}
}

// resolveProbeURL returns the full URL to probe and whether it targets a
// standard /ui/health manifest endpoint. When targetURL has no path (or "/"),
// "/ui/health" is appended.
func resolveProbeURL(targetURL string) (string, bool) {
	u, err := url.Parse(targetURL)
	if err != nil || u.Path == "" || u.Path == "/" {
		return strings.TrimRight(targetURL, "/") + "/ui/health", true
	}
	return targetURL, strings.HasSuffix(u.Path, "/ui/health")
}

// Probe hits the resolved health URL for targetURL and interprets the response.
func (p *Prober) Probe(ctx context.Context, targetURL string) domain.ProbeResult {
	probeURL, isUIHealth := resolveProbeURL(targetURL)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, probeURL, nil)
	if err != nil {
		return domain.ProbeResult{ProbeURL: probeURL, Error: err.Error()}
	}
	req.Header.Set("Cache-Control", "no-cache")

	resp, err := p.client.Do(req)
	if err != nil {
		return domain.ProbeResult{ProbeURL: probeURL, Error: err.Error(), HardFailure: isTLSIdentityError(err)}
	}
	defer resp.Body.Close()

	if !isUIHealth {
		return probeCustomHealth(probeURL, resp)
	}

	if resp.StatusCode != http.StatusOK && resp.StatusCode != statusNoUI {
		return domain.ProbeResult{
			Connected:  true,
			ProbeURL:   probeURL,
			StatusCode: resp.StatusCode,
			Error:      fmt.Sprintf("unexpected HTTP status %d (expected 200 or 267)", resp.StatusCode),
		}
	}

	manifest, err := decodeManifest(resp.Body)
	if err != nil {
		return domain.ProbeResult{
			Connected:  true,
			ProbeURL:   probeURL,
			StatusCode: resp.StatusCode,
			Error:      "invalid manifest: " + err.Error(),
		}
	}
	if manifest.Display == "" {
		manifest.Display = "nav"
	}
	return domain.ProbeResult{
		Manifest:    manifest,
		HasManifest: true,
		Connected:   true,
		UI:          resp.StatusCode == http.StatusOK,
		ProbeURL:    probeURL,
		StatusCode:  resp.StatusCode,
	}
}

// isTLSIdentityError reports whether err means that the server's certificate
// failed verification, as opposed to the server not being reachable.
func isTLSIdentityError(err error) bool {
	return isError[*tls.CertificateVerificationError](err) ||
		isError[x509.HostnameError](err) ||
		isError[x509.CertificateInvalidError](err) ||
		isError[x509.UnknownAuthorityError](err) ||
		isError[x509.SystemRootsError](err) ||
		isError[x509.UnhandledCriticalExtension](err) ||
		isError[x509.ConstraintViolationError](err)
}

func isError[T error](err error) bool {
	var target T
	return errors.As(err, &target)
}

func probeCustomHealth(probeURL string, resp *http.Response) domain.ProbeResult {
	if resp.StatusCode != http.StatusOK && resp.StatusCode != statusDegraded {
		return domain.ProbeResult{
			ProbeURL:   probeURL,
			StatusCode: resp.StatusCode,
			Error:      fmt.Sprintf("unexpected HTTP status %d", resp.StatusCode),
		}
	}
	// Custom health endpoints need not return a manifest; decoding is best
	// effort and a malformed body yields an empty manifest.
	manifest, err := decodeManifest(resp.Body)
	return domain.ProbeResult{
		Manifest:    manifest,
		HasManifest: err == nil && manifest.Name != "",
		Connected:   true,
		UI:          false,
		ProbeURL:    probeURL,
		StatusCode:  resp.StatusCode,
	}
}

// decodeManifest decodes a health response body as a
// workfort.common.v1.ServiceManifest (ProtoJSON, unknown fields ignored) and
// maps it onto the domain type.
func decodeManifest(body io.Reader) (domain.HealthManifest, error) {
	raw, err := io.ReadAll(io.LimitReader(body, maxManifestBytes))
	if err != nil {
		return domain.HealthManifest{}, err
	}
	var pb commonv1.ServiceManifest
	if err := wire.Unmarshal(raw, &pb); err != nil {
		rest, ok := withoutMalformedMetadata(raw)
		if !ok {
			return domain.HealthManifest{}, err
		}
		pb.Reset()
		if err := wire.Unmarshal(rest, &pb); err != nil {
			return domain.HealthManifest{}, err
		}
	}
	return manifestFromProto(&pb), nil
}

// withoutMalformedMetadata returns the manifest raw without those of its
// entity_prefixes and icon fields that don't decode, such as ones of the wrong
// JSON type, so that they can't invalidate the rest of it. It reports false if
// there are none.
func withoutMalformedMetadata(raw []byte) ([]byte, bool) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return nil, false
	}
	dropped := false
	for _, key := range []string{"entity_prefixes", "entityPrefixes", "icon"} {
		value, ok := fields[key]
		if !ok {
			continue
		}
		field := slices.Concat([]byte(`{"`+key+`":`), value, []byte("}"))
		if err := wire.Unmarshal(field, &commonv1.ServiceManifest{}); err != nil {
			log.Warn("dropping malformed field from health manifest", "field", key)
			delete(fields, key)
			dropped = true
		}
	}
	if !dropped {
		return nil, false
	}
	rest, err := json.Marshal(fields)
	return rest, err == nil
}

// manifestFromProto maps the shared wire manifest onto domain.HealthManifest.
func manifestFromProto(pb *commonv1.ServiceManifest) domain.HealthManifest {
	m := domain.HealthManifest{
		Name:      pb.GetName(),
		Label:     pb.GetLabel(),
		Route:     pb.GetRoute(),
		SetupMode: pb.GetSetupMode(),
		AdminOnly: pb.GetAdminOnly(),
		Display:   pb.GetDisplay(),
		WSPaths:   pb.GetWsPaths(),
		Version:   pb.GetVersion(),
		UIHash:    pb.GetUiHash(),
	}
	if cp := strings.TrimSpace(pb.GetCommandsPath()); cp != "" {
		if err := domain.ValidateCommandsPath(cp); err != nil {
			// An unsafe commands_path is dropped rather than failing the probe.
			log.Warn("dropping invalid commands_path from health manifest",
				"service", pb.GetName(), "err", err)
		} else {
			m.CommandsPath = cp
		}
	}
	if pb.NotificationPath != nil {
		np := pb.GetNotificationPath()
		m.NotificationPath = &np
	}
	m.NotificationSounds = notificationSounds(pb.GetName(), pb.GetNotificationSounds())
	m.Capabilities = capabilities(pb.GetName(), pb.GetCapabilities())
	m.CapabilityBasePaths = capabilityBasePaths(pb.GetName(), pb.GetCapabilityBasePaths())
	m.EntityPrefixes = entityPrefixes(pb.GetName(), pb.GetEntityPrefixes())
	m.Icon = icon(pb.GetName(), pb.GetIcon())
	return m
}

// notificationSounds validates the manifest's notification_sounds map. More
// than domain.MaxNotificationSounds entries drops the whole map; otherwise
// invalid keys or paths are dropped individually. Every drop is logged and
// none fails the probe. Pylon forwards paths only and never fetches audio.
func notificationSounds(service string, raw map[string]string) map[string]string {
	if len(raw) == 0 {
		return nil
	}
	if len(raw) > domain.MaxNotificationSounds {
		log.Warn("dropping notification_sounds from health manifest: too many entries",
			"service", service, "entries", len(raw), "max", domain.MaxNotificationSounds)
		return nil
	}
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		v = strings.TrimSpace(v)
		err := domain.ValidateNotificationSoundKey(k)
		if err == nil {
			err = domain.ValidateNotificationSoundPath(v)
		}
		if err != nil {
			log.Warn("dropping invalid notification_sounds entry from health manifest",
				"service", service, "key", k, "err", err)
			continue
		}
		out[k] = v
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// capabilities trims the manifest's capability names and drops empty ones. More
// than domain.MaxCapabilities entries drops the whole list. Names are relayed
// as-is: Pylon attaches no meaning to them.
func capabilities(service string, raw []string) []string {
	if len(raw) > domain.MaxCapabilities {
		log.Warn("dropping capabilities from health manifest: too many entries",
			"service", service, "entries", len(raw), "max", domain.MaxCapabilities)
		return nil
	}
	var out []string
	for _, c := range raw {
		if c = strings.TrimSpace(c); c != "" {
			out = append(out, c)
		}
	}
	return out
}

// capabilityBasePaths validates the manifest's capability_base_paths map. More
// than domain.MaxCapabilities entries drops the whole map; otherwise entries
// with an empty name or unsafe path are dropped individually. Every drop is
// logged and none fails the probe.
func capabilityBasePaths(service string, raw map[string]string) map[string]string {
	if len(raw) > domain.MaxCapabilities {
		log.Warn("dropping capability_base_paths from health manifest: too many entries",
			"service", service, "entries", len(raw), "max", domain.MaxCapabilities)
		return nil
	}
	out := make(map[string]string, len(raw))
	// Sorted so that names equal after trimming resolve the same way each probe.
	for _, k := range slices.Sorted(maps.Keys(raw)) {
		name, path := strings.TrimSpace(k), strings.TrimSpace(raw[k])
		err := domain.ValidateCapabilityBasePath(name, path)
		if err != nil {
			log.Warn("dropping invalid capability_base_paths entry from health manifest",
				"service", service, "capability", k, "err", err)
			continue
		}
		out[name] = path
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// entityPrefixes validates the manifest's entity_prefixes and drops invalid
// ones and duplicates, keeping the order. More than domain.MaxEntityPrefixes
// distinct prefixes drops the whole list. None of this fails the probe.
func entityPrefixes(service string, raw []string) []string {
	var out []string
	var firstErr error
	invalid := 0
	seen := make(map[string]bool)
	for _, p := range raw {
		if err := domain.ValidateEntityPrefix(p); err != nil {
			invalid++
			firstErr = cmp.Or(firstErr, err)
			continue
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	// One warning for all of them: their number is bounded only by the size of
	// the manifest.
	if invalid > 0 {
		log.Warn("dropping invalid entity_prefixes entries from health manifest",
			"service", service, "entries", invalid, "first_err", firstErr)
	}
	if len(out) > domain.MaxEntityPrefixes {
		log.Warn("dropping entity_prefixes from health manifest: too many entries",
			"service", service, "entries", len(out), "max", domain.MaxEntityPrefixes)
		return nil
	}
	return out
}

// icon returns the manifest's icon key, or "" with a warning if it is invalid.
func icon(service, raw string) string {
	if raw == "" {
		return ""
	}
	if err := domain.ValidateIcon(raw); err != nil {
		log.Warn("dropping invalid icon from health manifest", "service", service, "err", err)
		return ""
	}
	return raw
}
