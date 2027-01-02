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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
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
	// pageSize is the most items that the daemon puts on a page.
	pageSize = "200"
	// maxFile bounds what ReadFile reads. The daemon has the real limits.
	maxFile = 1 << 20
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

// ReadFile returns the content of the named file, or of stdin for "-".
func ReadFile(stdin io.Reader, name string) ([]byte, error) {
	return ReadFileUpTo(stdin, name, maxFile)
}

// ReadFileUpTo is ReadFile for a file of at most limit bytes.
func ReadFileUpTo(stdin io.Reader, name string, limit int) ([]byte, error) {
	in := stdin
	if name != "-" {
		f, err := os.Open(name)
		if err != nil {
			return nil, err
		}
		defer f.Close() //nolint:errcheck // only read
		in = f
	}
	raw, err := io.ReadAll(io.LimitReader(in, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > limit {
		return nil, fmt.Errorf("larger than %d bytes", limit)
	}
	return raw, nil
}

// ReadJSON is ReadFile for JSON, which it returns without its insignificant space,
// so that what PrintDocument printed is no larger than what the daemon sent.
func ReadJSON(stdin io.Reader, name string) ([]byte, error) {
	raw, err := ReadFile(stdin, name)
	if err != nil {
		return nil, err
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, raw); err != nil {
		return nil, fmt.Errorf("not valid JSON: %w", err)
	}
	return compact.Bytes(), nil
}

// Call sends one request to the management API, decodes the answer into out and
// returns it as it was sent. in is nil for a request without a body, and out
// for an answer without one. path is escaped, and may have a query.
func (c *Connection) Call(ctx context.Context, method, path string, in, out proto.Message) ([]byte, error) {
	var body []byte
	if in != nil {
		var err error
		if body, err = wire.Marshal(in); err != nil {
			return nil, fmt.Errorf("encode request: %w", err)
		}
	}
	raw, err := c.CallJSON(ctx, method, path, body)
	if err != nil {
		return nil, err
	}
	if out != nil {
		if err := wire.Unmarshal(raw, out); err != nil {
			return nil, fmt.Errorf("decode response: %w", err)
		}
	}
	return raw, nil
}

// CallJSON is Call for JSON that has no message type. body is nil for a request
// without one, and the answer is empty if the daemon sends none (204).
func (c *Connection) CallJSON(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	return c.CallRaw(ctx, method, path, "application/json", body)
}

// CallRaw is CallJSON for a body of any type.
func (c *Connection) CallRaw(ctx context.Context, method, path, contentType string, body []byte) ([]byte, error) {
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
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(base, "/")+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", contentType)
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
		return nil, fmt.Errorf("pylon answered %d: %s", resp.StatusCode, cmp.Or(refusal(raw), http.StatusText(resp.StatusCode)))
	}
	return raw, nil
}

// List gets all pages of a list and decodes them together into out. The answer is
// as the daemon sent it, or for more than one page an object with only the items.
// field is the name of the list in the answer.
func (c *Connection) List(ctx context.Context, path string, query url.Values, field string, out proto.Message) ([]byte, error) {
	query = maps.Clone(query)
	if query == nil {
		query = url.Values{}
	}
	query.Set("limit", pageSize)
	var raw []byte
	var items [][]byte
	for pages := 1; ; pages++ {
		var err error
		if raw, err = c.CallJSON(ctx, http.MethodGet, path+"?"+query.Encode(), nil); err != nil {
			return nil, err
		}
		var page map[string]json.RawMessage
		var list []json.RawMessage
		var next string
		if err := json.Unmarshal(raw, &page); err != nil {
			return nil, fmt.Errorf("decode response: %w", err)
		}
		if v, ok := page[field]; ok {
			if err := json.Unmarshal(v, &list); err != nil {
				return nil, fmt.Errorf("decode response: %s: %w", field, err)
			}
		}
		if v, ok := page["next_page_token"]; ok {
			if err := json.Unmarshal(v, &next); err != nil {
				return nil, fmt.Errorf("decode response: next_page_token: %w", err)
			}
		}
		for _, item := range list {
			items = append(items, item)
		}
		if next == "" {
			if pages > 1 {
				raw = fmt.Appendf(nil, `{%q:[%s]}`, field, bytes.Join(items, []byte(",")))
			}
			break
		}
		if next == query.Get("page_token") {
			return nil, errors.New("the daemon sent the same page twice")
		}
		query.Set("page_token", next)
	}
	if err := wire.Unmarshal(raw, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return raw, nil
}

// refusal returns the explanation in the body of a refused call, or "". Most
// calls send an AdminError. Those of routes send a RouteError, and those of
// network policies and ceremony origins an error of their own with the same
// fields.
func refusal(raw []byte) string {
	// The status says enough without an explanation, so errors don't matter.
	var admin pylonv1.AdminError
	if _ = wire.Unmarshal(raw, &admin); admin.GetError() != "" {
		return admin.GetError()
	}
	var coded pylonv1.RouteError
	if _ = wire.Unmarshal(raw, &coded); coded.GetMessage() == "" {
		return coded.GetCode()
	}
	var details []string
	if coded.GetCode() != "" {
		details = append(details, coded.GetCode())
	}
	if coded.GetField() != "" {
		details = append(details, "field "+coded.GetField())
	}
	if len(details) == 0 {
		return coded.GetMessage()
	}
	return coded.GetMessage() + " (" + strings.Join(details, ", ") + ")"
}
