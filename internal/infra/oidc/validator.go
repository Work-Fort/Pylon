// SPDX-License-Identifier: Apache-2.0
package oidc

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/charmbracelet/log"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"

	"github.com/Work-Fort/Pylon/internal/domain"
)

const (
	defaultRefreshInterval    = 5 * time.Minute
	defaultHTTPTimeout        = 10 * time.Second
	forcedRefreshCooldown     = 15 * time.Second
	maxDiscoveryResponseBytes = 1 << 20 // 1 MiB
)

// Config configures the OIDC JWKS bearer token validator.
type Config struct {
	IssuerURL       string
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
	allowedAudiences map[string]struct{}
	jwksCacheFile    string
	client           *http.Client

	mu            sync.RWMutex
	keySet        jwk.Set
	lastForcedRef time.Time

	refreshMu sync.Mutex
}

// New creates an OIDC token validator, fetches (or loads cached) JWKS, and
// starts a background refresh loop that runs until ctx is cancelled.
func New(ctx context.Context, cfg Config) (*Validator, error) {
	if strings.TrimSpace(cfg.IssuerURL) == "" {
		return nil, fmt.Errorf("oidc issuer URL is required")
	}
	if strings.TrimSpace(cfg.ClientID) == "" {
		return nil, fmt.Errorf("oidc client ID is required")
	}

	timeout := cfg.HTTPTimeout
	if timeout <= 0 {
		timeout = defaultHTTPTimeout
	}
	refreshInterval := cfg.RefreshInterval
	if refreshInterval <= 0 {
		refreshInterval = defaultRefreshInterval
	}

	httpClient, err := NewHTTPClientWithCACert(timeout, cfg.CACertPath)
	if err != nil {
		return nil, fmt.Errorf("configure oidc HTTP client: %w", err)
	}

	audiences := map[string]struct{}{
		cfg.ClientID: {},
	}
	for _, aud := range cfg.Audiences {
		trimmed := strings.TrimSpace(aud)
		if trimmed != "" {
			audiences[trimmed] = struct{}{}
		}
	}

	v := &Validator{
		issuerURL:        cfg.IssuerURL,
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

	go v.refreshLoop(ctx, refreshInterval)

	return v, nil
}

// NewHTTPClientWithCACert builds an *http.Client that trusts the system roots
// plus any PEM certificates in caCertPath (when non-empty).
func NewHTTPClientWithCACert(timeout time.Duration, caCertPath string) (*http.Client, error) {
	client := &http.Client{Timeout: timeout}
	if caCertPath == "" {
		return client, nil
	}

	pemBytes, err := os.ReadFile(caCertPath)
	if err != nil {
		return nil, fmt.Errorf("read CA cert %q: %w", caCertPath, err)
	}

	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("no valid PEM certificates found in %q", caCertPath)
	}

	client.Transport = &http.Transport{
		TLSClientConfig: &tls.Config{
			RootCAs:    pool,
			MinVersion: tls.VersionTLS12,
		},
	}
	return client, nil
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

	if tok.Issuer() != v.issuerURL {
		return domain.Claims{}, domain.ErrInvalidToken
	}
	if tok.Subject() == "" {
		return domain.Claims{}, domain.ErrInvalidToken
	}
	if !v.hasAllowedAudience(tok.Audience()) {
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
	username := stringClaim(tok, "preferred_username")
	if username == "" {
		username = stringClaim(tok, "username")
	}
	if username == "" {
		username = tok.Subject()
	}

	return domain.Claims{
		Subject:  tok.Subject(),
		Issuer:   tok.Issuer(),
		Username: username,
		Groups:   stringSliceClaim(tok, "groups"),
		Machine:  isMachine(tok),
	}
}

// isMachine reports whether the subject is an OIDC client. With the client
// credentials grant there is no user, so the subject names the client itself
// (RFC 9068, section 2.2), with the prefix "client-" at some providers.
func isMachine(tok jwt.Token) bool {
	clients := append([]string{stringClaim(tok, "azp"), stringClaim(tok, "client_id")}, tok.Audience()...)
	for _, client := range clients {
		if client != "" && (tok.Subject() == client || tok.Subject() == "client-"+client) {
			return true
		}
	}
	return false
}

func stringClaim(tok jwt.Token, name string) string {
	val, ok := tok.Get(name)
	if !ok {
		return ""
	}
	s, _ := val.(string)
	return s
}

func stringSliceClaim(tok jwt.Token, name string) []string {
	val, ok := tok.Get(name)
	if !ok {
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

	discoveryURL := strings.TrimRight(v.issuerURL, "/") + "/.well-known/openid-configuration"
	discBytes, err := v.fetchBytes(ctx, discoveryURL)
	if err != nil {
		return fmt.Errorf("fetch oidc discovery: %w", err)
	}

	var doc struct {
		JWKSURI string `json:"jwks_uri"`
	}
	if err := json.Unmarshal(discBytes, &doc); err != nil {
		return fmt.Errorf("decode oidc discovery: %w", err)
	}
	if strings.TrimSpace(doc.JWKSURI) == "" {
		return fmt.Errorf("oidc discovery missing jwks_uri")
	}

	jwksBytes, err := v.fetchBytes(ctx, doc.JWKSURI)
	if err != nil {
		return fmt.Errorf("fetch JWKS: %w", err)
	}

	set, err := jwk.Parse(jwksBytes)
	if err != nil {
		return fmt.Errorf("parse JWKS: %w", err)
	}

	v.mu.Lock()
	v.keySet = set
	v.mu.Unlock()

	if v.jwksCacheFile != "" {
		if err := writeFileAtomic(v.jwksCacheFile, jwksBytes); err != nil {
			log.Warn("failed to persist JWKS cache file", "path", v.jwksCacheFile, "err", err)
		}
	}

	return nil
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
	set, err := jwk.Parse(raw)
	if err != nil {
		return fmt.Errorf("parse cached JWKS: %w", err)
	}
	v.mu.Lock()
	v.keySet = set
	v.mu.Unlock()
	return nil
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
