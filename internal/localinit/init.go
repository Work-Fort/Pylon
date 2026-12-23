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
	"errors"
	"fmt"
	"slices"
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
// starts over and replaces the files. Afterwards it changes nothing, except that
// with --app-gateway it gives Pylon a key for Combine; see addGateway.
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

	var gateway *domain.LocalGatewayKey
	if o.appGateway {
		gateway = &domain.LocalGatewayKey{BaseURL: o.peerURLs[combine], Key: newKey(combine)}
	}
	seeds := o.buildSeeds(user, clientSecret, gateway, time.Now())
	created, err := store.InitLocal(ctx, content, auth, gateway, func() error {
		if err := writeSeeds(o.seedOut, seeds, o.owners); err != nil {
			return err
		}
		// Before the commit, because a rerun after it would not repair this.
		return chownDB(o.dbPath, o.owners[pylon])
	})
	if err != nil {
		return fmt.Errorf("initialize: %w", err)
	}
	if !created && gateway != nil {
		return o.addGateway(ctx, store, *gateway)
	}
	if !created {
		log.Info("already initialized", "db", o.dbPath)
		return nil
	}
	log.Info("initialized", "db", o.dbPath, "seeds", len(seeds), "username", user.Username)
	return nil
}

// addGateway stores k in an initialized store unless it has a key already, and
// writes the stored key to an update for Combine. The key is saved first, so a
// rerun after an interruption writes the same one.
func (o Options) addGateway(ctx context.Context, store domain.LocalStore, k domain.LocalGatewayKey) error {
	first, err := firstSeed(o.seedOut)
	if err != nil {
		return fmt.Errorf("read existing %s seed: %w", combine, err)
	}
	if first != nil {
		// Combine may not have started yet, and refuses an update until then.
		stored, err := store.GetLocalGatewayKey(ctx)
		if err != nil && !errors.Is(err, domain.ErrNotFound) {
			return err
		}
		if err == nil && slices.ContainsFunc(first.Identities, func(id seedIdentity) bool { return slices.Contains(id.Keys, stored.Key) }) {
			log.Info("already initialized", "db", o.dbPath)
			return nil
		}
		return fmt.Errorf("%s holds the %s seed of the first setup: start %s with it, then use an empty --seed-out", o.seedOut, combine, combine)
	}

	stored, added, err := store.AddLocalGatewayKey(ctx, k)
	if err != nil {
		return err
	}
	// Root may have created SQLite's side files.
	if err := chownDB(o.dbPath, o.owners[pylon]); err != nil {
		return err
	}
	if err := writeUpdate(o.seedOut, newUpdate(stored.Key, time.Now()), o.owners[combine]); err != nil {
		return err
	}
	log.Info("already initialized; wrote the app gateway key for "+combine, "db", o.dbPath, "new_key", added)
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
