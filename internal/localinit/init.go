// SPDX-License-Identifier: Apache-2.0
package localinit

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"time"

	"github.com/charmbracelet/log"
	"github.com/google/uuid"
	"github.com/lestrrat-go/jwx/v2/jwk"

	"github.com/Work-Fort/Pylon/internal/config"
	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/localauth"
)

// Run initializes store, which must be the database at the configured path, and
// writes the seed files. The database is committed last: until then, a rerun
// starts over and replaces the files. Afterwards it changes nothing.
func Run(ctx context.Context, store domain.LocalStore, o Options) error {
	user := domain.LocalUser{Username: o.username, DisplayName: o.displayName}
	id, err := uuid.NewRandom()
	if err != nil {
		return fmt.Errorf("generate user ID: %w", err)
	}
	user.Subject = id.String()

	auth := domain.LocalAuth{Issuer: o.issuer, Audience: audience, ClientID: clientID, User: user}
	clientSecret, hash := localauth.NewClientSecret()
	auth.ClientSecretHash = hash
	if auth.KeyID, auth.SigningKeyPEM, err = newSigningKey(); err != nil {
		return fmt.Errorf("generate signing key: %w", err)
	}

	content := domain.Seed{
		Settings: domain.Settings{PollInterval: config.DefaultPollInterval, ProbeTimeout: config.DefaultProbeTimeout},
		Grants: []domain.Grant{{
			PrincipalType: domain.PrincipalUser,
			Principal:     "sub:" + user.Subject,
			Role:          domain.RoleNameSuperAdmin,
		}},
	}
	for _, svc := range o.services {
		content.Services = append(content.Services, domain.ServiceRecord{
			Name: svc, URL: o.serviceURLs[svc], ProbeURL: o.probeURLs[svc],
		})
	}

	seeds := o.buildSeeds(user, clientSecret, time.Now())
	created, err := store.InitLocal(ctx, content, auth, func() error {
		if err := writeSeeds(o.seedOut, seeds, o.owners); err != nil {
			return err
		}
		// Before the commit, because a rerun after it would not repair this.
		return chownDB(o.dbPath, o.owners[pylon])
	})
	if err != nil {
		return fmt.Errorf("initialize: %w", err)
	}
	if !created {
		log.Info("already initialized", "db", o.dbPath)
		return nil
	}
	log.Info("initialized", "db", o.dbPath, "seeds", len(seeds), "username", user.Username)
	return nil
}

// newSigningKey returns an RS256 key in PKCS #8 PEM form and its RFC 7638
// thumbprint, which serves as the key ID.
func newSigningKey() (keyID, keyPEM string, err error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", "", err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", "", err
	}
	pub, err := jwk.FromRaw(&key.PublicKey)
	if err != nil {
		return "", "", err
	}
	thumbprint, err := pub.Thumbprint(crypto.SHA256)
	if err != nil {
		return "", "", err
	}
	return base64.RawURLEncoding.EncodeToString(thumbprint),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), nil
}
