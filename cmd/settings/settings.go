// SPDX-License-Identifier: Apache-2.0

// Package settings provides the settings command, which reads and changes the
// runtime settings of a running daemon through its API.
package settings

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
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

	"github.com/Work-Fort/Pylon/internal/config"
)

// Name is the name of the parent command.
const Name = "settings"

const (
	defaultURL  = "http://127.0.0.1:18000"
	path        = "/api/admin/settings"
	maxResponse = 1 << 20
	timeout     = 30 * time.Second
)

// keys lists the settings in the order that get prints them.
var keys = []string{"fort_name", "poll_interval", "probe_timeout", "route_private_addresses", "app_domain", "public_url"}

type connection struct {
	url, tokenFile, cert, key, caCert string
}

// NewCmd returns the settings command.
func NewCmd() *cobra.Command {
	var conn connection
	cmd := &cobra.Command{
		Use:   Name,
		Short: "Read and change the runtime settings of a running daemon",
		Long: `Read and change the runtime settings of a running daemon.

The settings are in the daemon's database, and a change applies at once, without
a restart. Settings: ` + strings.Join(keys, ", ") + `.

Sign in as an operator, or as a super admin to change app_domain or public_url, with a bearer token in PYLON_TOKEN or --token-file, or
with a client certificate at the mTLS listener.`,
	}
	f := cmd.PersistentFlags()
	f.StringVar(&conn.url, "url", "", "Base URL of the daemon (environment PYLON_URL; default "+defaultURL+")")
	f.StringVar(&conn.tokenFile, "token-file", "", "File with the bearer token (default: the environment variable PYLON_TOKEN)")
	f.StringVar(&conn.cert, "cert", "", "PEM client certificate for the mTLS listener")
	f.StringVar(&conn.key, "key", "", "PEM client key for the mTLS listener")
	f.StringVar(&conn.caCert, "ca-cert", "", "PEM CA certificate bundle to check the daemon with (default: the system roots)")
	cmd.MarkFlagsRequiredTogether("cert", "key")

	cmd.AddCommand(&cobra.Command{
		Use:   "get [key]",
		Short: "Print all settings, or the value of one",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 1 && !known(args[0]) {
				return unknown(args[0])
			}
			s, err := conn.call(cmd.Context(), http.MethodGet, nil)
			if err != nil {
				return err
			}
			if len(args) == 1 {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), value(s, args[0]))
				return err
			}
			return printAll(cmd.OutOrStdout(), s)
		},
	}, &cobra.Command{
		Use:   "set <key> <value>",
		Short: "Change one setting",
		Long: `Change one setting, and print all of them after the change.

route_private_addresses takes the whole new list, separated by commas. An empty
value ("") clears fort_name, route_private_addresses, app_domain or public_url.

public_url is where people and clients reach Pylon, such as https://fort.example.
Set it before app_domain.`,
		Example: `  pylon settings set fort_name "Example fort"
  pylon settings set route_private_addresses 10.20.0.5,10.20.0.6
  pylon settings set public_url https://fort.example
  pylon settings set app_domain ""`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			patch, err := patchFor(args[0], args[1])
			if err != nil {
				return err
			}
			s, err := conn.call(cmd.Context(), http.MethodPatch, patch)
			if err != nil {
				return err
			}
			return printAll(cmd.OutOrStdout(), s)
		},
	})
	return cmd
}

func known(key string) bool {
	for _, k := range keys {
		if k == key {
			return true
		}
	}
	return false
}

func unknown(key string) error {
	return fmt.Errorf("unknown setting %q: use one of %s", key, strings.Join(keys, ", "))
}

func patchFor(key, value string) (*pylonv1.PatchSettingsRequest, error) {
	switch key {
	case "fort_name":
		return &pylonv1.PatchSettingsRequest{FortName: &value}, nil
	case "poll_interval":
		return &pylonv1.PatchSettingsRequest{PollInterval: &value}, nil
	case "probe_timeout":
		return &pylonv1.PatchSettingsRequest{ProbeTimeout: &value}, nil
	case "route_private_addresses":
		return &pylonv1.PatchSettingsRequest{
			RoutePrivateAddresses: &pylonv1.RoutePrivateAddresses{Addresses: config.ParseCSV(value)},
		}, nil
	case "app_domain":
		return &pylonv1.PatchSettingsRequest{AppDomain: &value}, nil
	case "public_url":
		return &pylonv1.PatchSettingsRequest{PublicUrl: &value}, nil
	}
	return nil, unknown(key)
}

func value(s *pylonv1.Settings, key string) string {
	switch key {
	case "fort_name":
		return s.GetFortName()
	case "poll_interval":
		return s.GetPollInterval()
	case "probe_timeout":
		return s.GetProbeTimeout()
	case "route_private_addresses":
		return strings.Join(s.GetRoutePrivateAddresses(), ",")
	case "app_domain":
		return s.GetAppDomain()
	case "public_url":
		return s.GetPublicUrl()
	}
	return ""
}

func printAll(w io.Writer, s *pylonv1.Settings) error {
	for _, k := range keys {
		if _, err := fmt.Fprintf(w, "%s=%s\n", k, value(s, k)); err != nil {
			return err
		}
	}
	return nil
}

func (c connection) client() (*http.Client, error) {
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

func (c connection) token() (string, error) {
	if c.tokenFile == "" {
		return strings.TrimSpace(os.Getenv("PYLON_TOKEN")), nil
	}
	b, err := os.ReadFile(c.tokenFile)
	if err != nil {
		return "", fmt.Errorf("--token-file: %w", err)
	}
	return strings.TrimSpace(string(b)), nil
}

// call sends one request to the settings API. in is nil for none.
func (c connection) call(ctx context.Context, method string, in proto.Message) (*pylonv1.Settings, error) {
	base := cmp.Or(c.url, os.Getenv("PYLON_URL"), defaultURL)
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("--url must be an absolute http or https URL")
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
	out, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		var refused struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(out, &refused) // the status says enough without it
		return nil, fmt.Errorf("pylon answered %d: %s", resp.StatusCode, cmp.Or(refused.Error, http.StatusText(resp.StatusCode)))
	}
	var s pylonv1.Settings
	if err := wire.Unmarshal(out, &s); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return &s, nil
}
