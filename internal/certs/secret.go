// SPDX-License-Identifier: Apache-2.0

// Package certs gets the certificates of routes from ACME certificate
// authorities, keeps them in the store and renews them. Private keys leave this
// package only inside a tls.Certificate, or encrypted.
package certs

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// Names in the secret file.
const (
	secretEncryptionKey   = "encryption_key"
	secretInternalEABHMAC = "internal_eab_hmac"
)

// Secrets are the secrets that Pylon doesn't keep in its database.
type Secrets struct {
	aead        cipher.AEAD
	internalEAB []byte
}

// String keeps the secrets out of logs.
func (*Secrets) String() string { return "certs.Secrets(redacted)" }

// GoString keeps the secrets out of logs.
func (s *Secrets) GoString() string { return s.String() }

// ReadSecrets reads a secret file: lines of name=value, blank lines and lines
// starting with '#'. encryption_key is 32 bytes in base64 and required.
// internal_eab_hmac is the base64url HMAC key that the internal CA gave out for
// its External Account Binding. Errors never quote the file.
func ReadSecrets(path string) (*Secrets, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read secret file: %w", err)
	}
	values := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		name = strings.TrimSpace(name)
		if !ok || (name != secretEncryptionKey && name != secretInternalEABHMAC) {
			return nil, fmt.Errorf("secret file: line %d is not %s=... or %s=...", n, secretEncryptionKey, secretInternalEABHMAC)
		}
		values[name] = strings.TrimSpace(value)
	}
	if err := sc.Err(); err != nil {
		return nil, errors.New("secret file: a line is too long")
	}
	key, err := decodeSecret(values[secretEncryptionKey])
	if err != nil || len(key) != 32 {
		return nil, fmt.Errorf("secret file: %s must be 32 bytes in base64", secretEncryptionKey)
	}
	s, err := newSecrets(key)
	if err != nil {
		return nil, err
	}
	if v := values[secretInternalEABHMAC]; v != "" {
		if s.internalEAB, err = decodeSecret(v); err != nil {
			return nil, fmt.Errorf("secret file: %s must be base64", secretInternalEABHMAC)
		}
	}
	return s, nil
}

func newSecrets(key []byte) (*Secrets, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, errors.New("bad encryption key")
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Secrets{aead: aead}, nil
}

// decodeSecret reads standard or URL base64, padded or not. Its error doesn't
// quote the value.
func decodeSecret(v string) ([]byte, error) {
	v = strings.NewReplacer("+", "-", "/", "_").Replace(strings.TrimRight(v, "="))
	b, err := base64.RawURLEncoding.DecodeString(v)
	if err != nil || len(b) == 0 {
		return nil, errors.New("not base64")
	}
	return b, nil
}

// seal encrypts plain. context says what it is, and open needs the same one,
// so that a stored key can't be passed off as another.
func (s *Secrets) seal(plain []byte, context string) []byte {
	nonce := make([]byte, s.aead.NonceSize())
	rand.Read(nonce) //nolint:errcheck // never fails
	return s.aead.Seal(nonce, nonce, plain, []byte(context))
}

func (s *Secrets) open(sealed []byte, context string) ([]byte, error) {
	n := s.aead.NonceSize()
	if len(sealed) < n {
		return nil, errors.New("not an encrypted value")
	}
	plain, err := s.aead.Open(nil, sealed[:n], sealed[n:], []byte(context))
	if err != nil {
		return nil, errors.New("can't be decrypted with the encryption key of the secret file")
	}
	return plain, nil
}

const keyCheckContext = "pylon route certificate key check"

// check fails when the store was filled with another encryption key. Going on
// would order every certificate again and lose the CA accounts.
func (s *Secrets) check(ctx context.Context, store domain.CertificateStore) error {
	stored, err := store.CertificateKeyCheck(ctx, s.seal(nil, keyCheckContext))
	if err != nil {
		return err
	}
	if _, err := s.open(stored, keyCheckContext); err != nil {
		return errors.New("the encryption key of the secret file isn't the one the database was written with")
	}
	return nil
}
