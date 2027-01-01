// SPDX-License-Identifier: Apache-2.0

// Package localauth is the OpenID Connect provider of a single-host install. It
// signs in the one user created by local-init without asking for a password, so
// whoever holds the client secret is that user. See docs/local-auth.md.
package localauth

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jwt"

	"github.com/Work-Fort/Pylon/internal/domain"
)

const (
	// redirectURI is the loopback listener of the WorkFort application, the
	// only client there is.
	redirectURI = "http://127.0.0.1:16199/auth/callback"

	tokenTTL   = time.Hour
	refreshTTL = 30 * 24 * time.Hour
)

// Provider issues and validates the tokens of a single-host install.
type Provider struct {
	store  domain.LocalAuthStore
	auth   domain.LocalAuth
	host   string // host[:port] of the issuer, without a default port
	scheme string
	key    jwk.Key
	public jwk.Key
	jwks   []byte
	now    func() time.Time

	// mu also covers issuing tokens for a code, so that a replayed code always
	// finds the refresh token it has to revoke.
	mu    sync.Mutex
	codes map[string]*grant // by hash
}

var _ domain.TokenValidator = (*Provider)(nil)

// New loads the identity provider state that local-init wrote.
func New(ctx context.Context, store domain.LocalAuthStore) (*Provider, error) {
	auth, err := store.GetLocalAuth(ctx)
	if errors.Is(err, domain.ErrNotFound) {
		return nil, errors.New("the database was not initialized by pylon local-init")
	}
	if err != nil {
		return nil, err
	}
	for name, value := range map[string]string{
		"issuer": auth.Issuer, "audience": auth.Audience, "client ID": auth.ClientID, "key ID": auth.KeyID,
		"signing key": auth.SigningKeyPEM, "user ID": auth.User.Subject, "username": auth.User.Username,
	} {
		if value == "" {
			return nil, fmt.Errorf("the database has no %s; run pylon local-init on a new database", name)
		}
	}

	p := &Provider{store: store, auth: auth, now: time.Now, codes: map[string]*grant{}}
	if p.scheme, p.host, err = parseIssuer(auth.Issuer); err != nil {
		return nil, fmt.Errorf("issuer %q %w", auth.Issuer, err)
	}
	if err := p.loadKey(); err != nil {
		return nil, fmt.Errorf("load signing key: %w", err)
	}
	if auth.ClientSecretHash == "" {
		return nil, errors.New("the database is from a version without a client secret; run pylon local-secret reset to create one")
	}
	return p, nil
}

// CheckIssuer reports why issuer can't be used for local sign-in.
func CheckIssuer(issuer string) error {
	_, _, err := parseIssuer(issuer)
	return err
}

// NewClientSecret returns a client secret and the hash to store.
func NewClientSecret() (secret, hash string) {
	secret = randomToken()
	return secret, hashToken(secret)
}

// parseIssuer returns the scheme and normalized host of a loopback issuer. It
// must be a bare origin, because some services trim a trailing slash before
// they compare it with the token.
func parseIssuer(issuer string) (scheme, host string, err error) {
	u, err := url.Parse(issuer)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || issuer != u.Scheme+"://"+u.Host {
		return "", "", errors.New("must be http(s)://<host>[:<port>] without a path or trailing slash")
	}
	name := u.Hostname()
	if ip := net.ParseIP(name); name != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return "", "", errors.New("must have a loopback host")
	}
	return u.Scheme, normalizeHost(u.Scheme, u.Host), nil
}

// normalizeHost drops the default port, which clients omit from Host.
func normalizeHost(scheme, host string) string {
	port := ":80"
	if scheme == "https" {
		port = ":443"
	}
	return strings.TrimSuffix(strings.ToLower(host), port)
}

// loadKey never includes the key in an error.
func (p *Provider) loadKey() error {
	block, _ := pem.Decode([]byte(p.auth.SigningKeyPEM))
	if block == nil {
		return errors.New("not a PEM block")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return errors.New("not a PKCS #8 key")
	}
	raw, ok := parsed.(*rsa.PrivateKey)
	if !ok || raw.N.BitLen() < 2048 {
		return errors.New("not an RSA key of at least 2048 bits")
	}
	if p.key, err = jwk.Import(raw); err != nil {
		return err
	}
	for name, value := range map[string]any{
		jwk.KeyIDKey: p.auth.KeyID, jwk.AlgorithmKey: jwa.RS256(), jwk.KeyUsageKey: jwk.ForSignature,
	} {
		if err := p.key.Set(name, value); err != nil {
			return err
		}
	}
	if p.public, err = p.key.PublicKey(); err != nil {
		return err
	}
	set := jwk.NewSet()
	if err := set.AddKey(p.public); err != nil {
		return err
	}
	p.jwks, err = json.Marshal(set)
	return err
}

// Discovery returns what clients need to sign in here.
func (p *Provider) Discovery() domain.OIDCDiscovery {
	return domain.OIDCDiscovery{IssuerURL: p.auth.Issuer, ClientID: p.auth.ClientID, Scopes: slices.Clone(scopes)}
}

// Audience is what services must accept in the tokens of this provider.
func (p *Provider) Audience() string { return p.auth.Audience }

// JWKSURL is where the public key is, on the host of the issuer.
func (p *Provider) JWKSURL() string { return p.auth.Issuer + jwksPath }

// ShellURL is where the WorkFort application, the only client there is, listens.
func (p *Provider) ShellURL() string { return strings.TrimSuffix(redirectURI, "/auth/callback") }

// Admin names the local user, who always is a super admin: nobody else could
// repair the policy of a single-user install.
func (p *Provider) Admin() domain.PrincipalRef {
	return domain.PrincipalRef{Type: domain.PrincipalUser, Principal: "sub:" + p.auth.User.Subject}
}

// Validate checks a token this provider issued, without any request.
func (p *Provider) Validate(_ context.Context, rawToken string) (domain.Claims, error) {
	tok, err := jwt.Parse([]byte(rawToken),
		jwt.WithKey(jwa.RS256(), p.public),
		jwt.WithClock(jwt.ClockFunc(p.now)),
		jwt.WithRequiredClaim(jwt.ExpirationKey),
		jwt.WithIssuer(p.auth.Issuer),
		jwt.WithAudience(p.auth.Audience),
		jwt.WithSubject(p.auth.User.Subject),
	)
	if err != nil {
		return domain.Claims{}, domain.ErrInvalidToken
	}
	subject, _ := tok.Subject()
	issuer, _ := tok.Issuer()
	expiresAt, _ := tok.Expiration()
	return domain.Claims{Subject: subject, Issuer: issuer, Username: p.auth.User.Username, ExpiresAt: expiresAt}, nil
}

// sign issues a token for the local user. The audience names the services,
// which is what they check, and the client, which OpenID Connect requires.
func (p *Provider) sign(nonce string) (string, error) {
	now := p.now()
	b := jwt.NewBuilder().
		Issuer(p.auth.Issuer).
		Subject(p.auth.User.Subject).
		Audience([]string{p.auth.Audience, p.auth.ClientID}).
		IssuedAt(now).
		Expiration(now.Add(tokenTTL)).
		Claim("azp", p.auth.ClientID).
		Claim("preferred_username", p.auth.User.Username).
		Claim("name", p.auth.User.DisplayName)
	if nonce != "" {
		b = b.Claim("nonce", nonce)
	}
	tok, err := b.Build()
	if err != nil {
		return "", err
	}
	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.RS256(), p.key))
	return string(signed), err
}
