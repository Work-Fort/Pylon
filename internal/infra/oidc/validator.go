// SPDX-License-Identifier: Apache-2.0
package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/charmbracelet/log"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/tlsclient"
)

const (
	defaultRefreshInterval    = 5 * time.Minute
	defaultHTTPTimeout        = 10 * time.Second
	forcedRefreshCooldown     = 15 * time.Second
	maxDiscoveryResponseBytes = 1 << 20 // 1 MiB
)

// Config configures the OIDC JWKS bearer token validator.
type Config struct {
	IssuerURL string
	// JWKSURL is where to fetch the JWKS. If empty, the discovery document of
	// the issuer says where; if set, that document is never read.
	JWKSURL string
	// ClientID is accepted as an audience, like each of Audiences. At least
	// one of them must be set.
	ClientID        string
	Audiences       []string
	CACertPath      string
	JWKSCacheFile   string
	RefreshInterval time.Duration
	HTTPTimeout     time.Duration
}

// Validator verifies OIDC JWT bearer tokens using the issuer's JWKS.
type Validator struct {
	issuerURL        string
	jwksURL          string // empty: ask the issuer
	allowedAudiences map[string]struct{}
	jwksCacheFile    string
	client           *http.Client

	mu            sync.RWMutex
	keySet        jwk.Set
	discoveredURL string // where keySet came from, if the issuer said so
	lastForcedRef time.Time

	refreshMu sync.Mutex
	refreshes sync.WaitGroup // the background loop
}

// New creates an OIDC token validator, fetches (or loads cached) JWKS, and
// starts a background refresh loop that runs until ctx is cancelled.
func New(ctx context.Context, cfg Config) (*Validator, error) {
	if strings.TrimSpace(cfg.IssuerURL) == "" {
		return nil, fmt.Errorf("oidc issuer URL is required")
	}
	jwksURL := strings.TrimSpace(cfg.JWKSURL)
	if jwksURL != "" {
		if err := checkJWKSURL(jwksURL); err != nil {
			return nil, err
		}
	}
	audiences := map[string]struct{}{}
	for _, aud := range append([]string{cfg.ClientID}, cfg.Audiences...) {
		if trimmed := strings.TrimSpace(aud); trimmed != "" {
			audiences[trimmed] = struct{}{}
		}
	}
	if len(audiences) == 0 {
		return nil, errors.New("at least one OIDC audience (--oidc-client-id or --oidc-audiences) is required")
	}

	timeout := cfg.HTTPTimeout
	if timeout <= 0 {
		timeout = defaultHTTPTimeout
	}
	refreshInterval := cfg.RefreshInterval
	if refreshInterval <= 0 {
		refreshInterval = defaultRefreshInterval
	}

	httpClient, err := tlsclient.NewHTTPClientWithCACert(timeout, cfg.CACertPath)
	if err != nil {
		return nil, fmt.Errorf("configure oidc HTTP client: %w", err)
	}

	v := &Validator{
		issuerURL:        cfg.IssuerURL,
		jwksURL:          jwksURL,
		allowedAudiences: audiences,
		jwksCacheFile:    cfg.JWKSCacheFile,
		client:           httpClient,
	}

	if err := v.refresh(ctx); err != nil {
		if cfg.JWKSCacheFile == "" {
			return nil, fmt.Errorf("initial JWKS fetch failed: %w", err)
		}
		if cacheErr := v.loadFromCache(); cacheErr != nil {
			return nil, fmt.Errorf("initial JWKS fetch failed (%v) and cache load failed: %w", err, cacheErr)
		}
		log.Warn("initial JWKS fetch failed; using cached JWKS", "err", err, "cache_file", cfg.JWKSCacheFile)
	}

	v.refreshes.Go(func() { v.refreshLoop(ctx, refreshInterval) })

	return v, nil
}

// Wait returns once the background refresh loop has ended, after the context
// given to New.
func (v *Validator) Wait() { v.refreshes.Wait() }

// JWKSURL returns the configured JWKS URL, else the one from which the issuer's
// keys were last fetched. It is empty while Pylon only has keys from the cache
// file. It makes no request. The URL may hold credentials.
func (v *Validator) JWKSURL() string {
	if v.jwksURL != "" {
		return v.jwksURL
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.discoveredURL
}

func checkJWKSURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid OIDC JWKS URL (--oidc-jwks-url): %w", err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return fmt.Errorf("invalid OIDC JWKS URL (--oidc-jwks-url) %q: must be http(s)://<host>[:<port>]/<path>", u.Redacted())
	}
	return nil
}

// Validate verifies the signature, expiration, issuer, subject, and audience
// of rawToken and returns the extracted claims.
func (v *Validator) Validate(ctx context.Context, rawToken string) (domain.Claims, error) {
	if strings.TrimSpace(rawToken) == "" {
		return domain.Claims{}, domain.ErrInvalidToken
	}

	tok, err := v.parseWithCurrentKeys(rawToken)
	if err != nil {
		if v.shouldAttemptForcedRefresh() {
			if refErr := v.refresh(ctx); refErr == nil {
				tok, err = v.parseWithCurrentKeys(rawToken)
			}
		}
	}
	if err != nil {
		return domain.Claims{}, domain.ErrInvalidToken
	}

	if issuer, _ := tok.Issuer(); issuer != v.issuerURL {
		return domain.Claims{}, domain.ErrInvalidToken
	}
	if subject, _ := tok.Subject(); subject == "" {
		return domain.Claims{}, domain.ErrInvalidToken
	}
	if audience, _ := tok.Audience(); !v.hasAllowedAudience(audience) {
		return domain.Claims{}, domain.ErrInvalidToken
	}

	return extractClaims(tok), nil
}

func (v *Validator) parseWithCurrentKeys(rawToken string) (jwt.Token, error) {
	v.mu.RLock()
	set := v.keySet
	v.mu.RUnlock()

	if set == nil {
		return nil, errors.New("no JWKS loaded")
	}

	return jwt.Parse(
		[]byte(rawToken),
		jwt.WithKeySet(set, jws.WithInferAlgorithmFromKey(true)),
		jwt.WithValidate(true),
		jwt.WithAcceptableSkew(30*time.Second),
	)
}

func (v *Validator) shouldAttemptForcedRefresh() bool {
	v.mu.Lock()
	defer v.mu.Unlock()

	now := time.Now()
	if now.Sub(v.lastForcedRef) < forcedRefreshCooldown {
		return false
	}
	v.lastForcedRef = now
	return true
}

func (v *Validator) hasAllowedAudience(auds []string) bool {
	for _, a := range auds {
		if _, ok := v.allowedAudiences[a]; ok {
			return true
		}
	}
	return false
}

func extractClaims(tok jwt.Token) domain.Claims {
	subject, _ := tok.Subject()
	issuer, _ := tok.Issuer()
	expiresAt, _ := tok.Expiration()
	username := stringClaim(tok, "preferred_username")
	if username == "" {
		username = stringClaim(tok, "username")
	}
	if username == "" {
		username = subject
	}

	return domain.Claims{
		Subject:   subject,
		Issuer:    issuer,
		Username:  username,
		Groups:    stringSliceClaim(tok, "groups"),
		Machine:   isMachine(tok),
		ExpiresAt: expiresAt,
	}
}

// isMachine reports whether the subject is an OIDC client. With the client
// credentials grant there is no user, so the subject names the client itself
// (RFC 9068, section 2.2), with the prefix "client-" at some providers.
func isMachine(tok jwt.Token) bool {
	subject, _ := tok.Subject()
	audience, _ := tok.Audience()
	clients := append([]string{stringClaim(tok, "azp"), stringClaim(tok, "client_id")}, audience...)
	for _, client := range clients {
		if client != "" && (subject == client || subject == "client-"+client) {
			return true
		}
	}
	return false
}

func stringClaim(tok jwt.Token, name string) string {
	var val any
	if err := tok.Get(name, &val); err != nil {
		return ""
	}
	s, _ := val.(string)
	return s
}

func stringSliceClaim(tok jwt.Token, name string) []string {
	var val any
	if err := tok.Get(name, &val); err != nil {
		return nil
	}
	switch raw := val.(type) {
	case []string:
		out := make([]string, len(raw))
		copy(out, raw)
		return out
	case []any:
		out := make([]string, 0, len(raw))
		for _, item := range raw {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func (v *Validator) refreshLoop(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := v.refresh(ctx); err != nil {
				log.Warn("JWKS refresh failed; retaining cached keys", "err", err)
			}
		}
	}
}

func (v *Validator) refresh(ctx context.Context) error {
	v.refreshMu.Lock()
	defer v.refreshMu.Unlock()

	jwksURL := v.jwksURL
	if jwksURL == "" {
		var err error
		if jwksURL, err = v.discoverJWKSURL(ctx); err != nil {
			return err
		}
	}

	jwksBytes, err := v.fetchBytes(ctx, jwksURL)
	if err != nil {
		return fmt.Errorf("fetch JWKS: %w", err)
	}

	set, err := parseJWKS(jwksBytes)
	if err != nil {
		return fmt.Errorf("parse JWKS: %w", err)
	}

	v.mu.Lock()
	v.keySet = set
	if v.jwksURL == "" {
		v.discoveredURL = jwksURL
	}
	v.mu.Unlock()

	if v.jwksCacheFile != "" {
		if err := writeFileAtomic(v.jwksCacheFile, jwksBytes); err != nil {
			log.Warn("failed to persist JWKS cache file", "path", v.jwksCacheFile, "err", err)
		}
	}

	return nil
}

// discoverJWKSURL reads the JWKS URL from the issuer's discovery document.
func (v *Validator) discoverJWKSURL(ctx context.Context) (string, error) {
	discoveryURL := strings.TrimRight(v.issuerURL, "/") + "/.well-known/openid-configuration"
	discBytes, err := v.fetchBytes(ctx, discoveryURL)
	if err != nil {
		return "", fmt.Errorf("fetch oidc discovery: %w", err)
	}

	var doc struct {
		JWKSURI string `json:"jwks_uri"`
	}
	if err := json.Unmarshal(discBytes, &doc); err != nil {
		return "", fmt.Errorf("decode oidc discovery: %w", err)
	}
	jwksURI := strings.TrimSpace(doc.JWKSURI)
	if jwksURI == "" {
		return "", fmt.Errorf("oidc discovery missing jwks_uri")
	}
	return jwksURI, nil
}

func (v *Validator) fetchBytes(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := v.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s returned status %d", url, resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDiscoveryResponseBytes))
	if err != nil {
		return nil, err
	}
	return body, nil
}

func (v *Validator) loadFromCache() error {
	raw, err := os.ReadFile(v.jwksCacheFile)
	if err != nil {
		return err
	}
	set, err := parseJWKS(raw)
	if err != nil {
		return fmt.Errorf("parse cached JWKS: %w", err)
	}
	v.mu.Lock()
	v.keySet = set
	v.mu.Unlock()
	return nil
}

// parseJWKS skips keys of kinds unknown here, as RFC 7517, section 5 advises, so
// that one of them doesn't make the issuer's other keys unusable. It fails if no
// key is left.
func parseJWKS(raw []byte) (jwk.Set, error) {
	set, err := jwk.Parse(raw)
	if err == nil {
		return set, nil
	}
	known, ignoreErr := jwk.Parse(raw, jwk.WithIgnoreParseError(true))
	if ignoreErr != nil || known.Len() == 0 {
		return nil, err
	}
	return known, nil
}

func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".jwks-cache-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
