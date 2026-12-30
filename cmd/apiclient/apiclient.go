// SPDX-License-Identifier: Apache-2.0

// Package apiclient is what the commands that talk to a running daemon share:
// the connection flags, and calls to its management API.
package apiclient

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/Work-Fort/Proto/wire"
	"github.com/spf13/cobra"
	"google.golang.org/protobuf/proto"
)

const (
	defaultURL  = "http://127.0.0.1:18000"
	maxResponse = 16 << 20
	timeout     = 30 * time.Second
)

// Connection says how to reach a daemon and sign in to it.
type Connection struct {
	urlFlag                           string
	url, tokenFile, cert, key, caCert string
}

// AddFlags adds the connection flags to cmd and its subcommands. urlFlag names
// the one for the daemon's base URL: "url", unless a subcommand needs that name
// for something else.
func (c *Connection) AddFlags(cmd *cobra.Command, urlFlag string) {
	c.urlFlag = urlFlag
	f := cmd.PersistentFlags()
	f.StringVar(&c.url, urlFlag, "", "Base URL of the daemon (environment PYLON_URL; default "+defaultURL+")")
	f.StringVar(&c.tokenFile, "token-file", "", "File with the bearer token (default: the environment variable PYLON_TOKEN)")
	f.StringVar(&c.cert, "cert", "", "PEM client certificate for the mTLS listener")
	f.StringVar(&c.key, "key", "", "PEM client key for the mTLS listener")
	f.StringVar(&c.caCert, "ca-cert", "", "PEM CA certificate bundle to check the daemon with (default: the system roots)")
	cmd.MarkFlagsRequiredTogether("cert", "key")
}

func (c *Connection) client() (*http.Client, error) {
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if c.caCert != "" {
		pem, err := os.ReadFile(c.caCert)
		if err != nil {
			return nil, fmt.Errorf("--ca-cert: %w", err)
		}
		tlsConfig.RootCAs = x509.NewCertPool()
		if !tlsConfig.RootCAs.AppendCertsFromPEM(pem) {
			return nil, errors.New("--ca-cert: no certificates in the file")
		}
	}
	if c.cert != "" {
		pair, err := tls.LoadX509KeyPair(c.cert, c.key)
		if err != nil {
			return nil, fmt.Errorf("--cert: %w", err)
		}
		tlsConfig.Certificates = []tls.Certificate{pair}
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: tlsConfig},
		// The API never redirects; don't take the credentials elsewhere.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

func (c *Connection) token() (string, error) {
	if c.tokenFile == "" {
		return strings.TrimSpace(os.Getenv("PYLON_TOKEN")), nil
	}
	b, err := os.ReadFile(c.tokenFile)
	if err != nil {
		return "", fmt.Errorf("--token-file: %w", err)
	}
	return strings.TrimSpace(string(b)), nil
}

// Call sends one request to the management API, decodes the answer into out and
// returns it as it was sent. in is nil for a request without a body, and out
// for an answer without one. path is escaped, and may have a query.
func (c *Connection) Call(ctx context.Context, method, path string, in, out proto.Message) ([]byte, error) {
	base := cmp.Or(c.url, os.Getenv("PYLON_URL"), defaultURL)
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("--%s must be an absolute http or https URL", c.urlFlag)
	}
	hc, err := c.client()
	if err != nil {
		return nil, err
	}
	token, err := c.token()
	if err != nil {
		return nil, err
	}
	var body []byte
	if in != nil {
		if body, err = wire.Marshal(in); err != nil {
			return nil, fmt.Errorf("encode request: %w", err)
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(base, "/")+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close() //nolint:errcheck // only read
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if len(raw) > maxResponse {
		return nil, fmt.Errorf("read response: larger than %d bytes", maxResponse)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var refused pylonv1.AdminError
		_ = wire.Unmarshal(raw, &refused) // the status says enough without it
		return nil, fmt.Errorf("pylon answered %d: %s", resp.StatusCode, cmp.Or(refused.GetError(), http.StatusText(resp.StatusCode)))
	}
	if out != nil {
		if err := wire.Unmarshal(raw, out); err != nil {
			return nil, fmt.Errorf("decode response: %w", err)
		}
	}
	return raw, nil
}
