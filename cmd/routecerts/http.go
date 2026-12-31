// SPDX-License-Identifier: Apache-2.0
package routecerts

import (
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"os"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/spf13/cobra"

	"github.com/Work-Fort/Pylon/cmd/apiclient"
	"github.com/Work-Fort/Pylon/internal/domain"
)

const (
	settingsPath = "/v1/certificate-settings"
	grantsPath   = "/v1/host-suffix-grants"
	internalPath = "/v1/internal-suffixes"
)

// api is a running daemon that the commands talk to instead of its database.
type api struct {
	conn apiclient.Connection
	json bool
}

// apiFlags are the flags that mean nothing to a command on the database.
var apiFlags = []string{"token-file", "cert", "key", "ca-cert", "json"}

func (a *api) addFlags(cmd *cobra.Command) {
	a.conn.AddFlags(cmd, "url")
	cmd.PersistentFlags().Lookup("url").Usage = "Base URL of a running daemon to use instead of the database (environment PYLON_URL)"
	cmd.PersistentFlags().BoolVar(&a.json, "json", false, "Print the JSON of the API, which a removal leaves out; only with --url or PYLON_URL")
	for _, db := range []string{"db-path", "database-url"} {
		cmd.MarkFlagsMutuallyExclusive("url", db)
	}
}

// OverHTTP reports whether cmd, one of the route-certs commands with its flags
// parsed, talks to a running daemon: --url or PYLON_URL is set, and no flag
// names a database.
func OverHTTP(cmd *cobra.Command) bool {
	f := cmd.Flags()
	if f.Changed("db-path") || f.Changed("database-url") {
		return false
	}
	u := f.Lookup("url")
	return u != nil && u.Value.String() != "" || os.Getenv("PYLON_URL") != ""
}

// checkNoAPIFlags refuses flags that a command on the database would ignore.
func checkNoAPIFlags(cmd *cobra.Command) error {
	for _, name := range apiFlags {
		if cmd.Flags().Changed(name) {
			return fmt.Errorf("--%s is only for a running daemon: set --url or PYLON_URL, without --db-path and --database-url", name)
		}
	}
	return nil
}

// settings changes the settings whose flags were given to those of in. Without
// any it only reads them.
func (a *api) settings(cmd *cobra.Command, in domain.CertificateSettings) error {
	var req pylonv1.UpdateCertificateSettingsRequest
	change := false
	for name, set := range map[string]func(){
		"internal-directory":    func() { req.InternalDirectoryUrl = &in.InternalDirectory },
		"internal-eab-key-id":   func() { req.InternalEabKeyId = &in.InternalKeyID },
		"public-enabled":        func() { req.PublicEnabled = &in.PublicEnabled },
		"public-directory":      func() { req.PublicDirectoryUrl = &in.PublicDirectory },
		"public-dns-provider":   func() { req.PublicDnsProvider = &in.PublicDNSProvider },
		"public-dns-zone-id":    func() { req.PublicDnsZoneId = &in.PublicDNSZoneID },
		"public-names-per-week": func() { n := uint32(in.PublicNamesPerWeek); req.PublicNamesPerWeek = &n },
		"check-http-names":      func() { req.CheckHttpNames = &in.CheckHTTPNames },
	} {
		if cmd.Flags().Changed(name) {
			set()
			change = true
		}
	}
	// The request can't carry these, so the API can't refuse them.
	if n := in.PublicNamesPerWeek; n < 0 || int64(n) > math.MaxUint32 {
		return fmt.Errorf("--public-names-per-week must be from 0 to %d", uint32(math.MaxUint32))
	}

	var now pylonv1.GetCertificateSettingsResponse
	raw, err := a.conn.Call(cmd.Context(), http.MethodGet, settingsPath, nil, &now)
	if err != nil {
		return err
	}
	s := now.GetSettings()
	if change {
		req.BaseRevision = s.GetRevision()
		var out pylonv1.UpdateCertificateSettingsResponse
		if raw, err = a.conn.Call(cmd.Context(), http.MethodPatch, settingsPath, &req, &out); err != nil {
			return err
		}
		s = out.GetSettings()
	}
	if a.json {
		return apiclient.PrintJSON(cmd.OutOrStdout(), raw)
	}
	return printSettings(cmd.OutOrStdout(), domain.CertificateSettings{
		InternalDirectory: s.GetInternalDirectoryUrl(), InternalKeyID: s.GetInternalEabKeyId(),
		PublicEnabled: s.GetPublicEnabled(), PublicDirectory: s.GetPublicDirectoryUrl(),
		PublicDNSProvider: s.GetPublicDnsProvider(), PublicDNSZoneID: s.GetPublicDnsZoneId(),
		PublicNamesPerWeek: int(s.GetPublicNamesPerWeek()), CheckHTTPNames: s.GetCheckHttpNames(),
	})
}

func (a *api) listInternal(cmd *cobra.Command, _ []string) error {
	var out pylonv1.ListInternalSuffixesResponse
	raw, err := a.conn.List(cmd.Context(), internalPath, nil, "suffixes", &out)
	if err != nil {
		return err
	}
	if a.json {
		return apiclient.PrintJSON(cmd.OutOrStdout(), raw)
	}
	list := make([]string, 0, len(out.GetSuffixes()))
	for _, s := range out.GetSuffixes() {
		list = append(list, s.GetSuffix())
	}
	return printSuffixes(cmd.OutOrStdout(), list)
}

func (a *api) addInternal(cmd *cobra.Command, args []string) error {
	at, err := pathOf(internalPath, args)
	if err != nil {
		return err
	}
	raw, err := a.conn.Call(cmd.Context(), http.MethodPut, at, nil, nil)
	return a.printAdded(cmd, raw, err)
}

func (a *api) listGrants(cmd *cobra.Command, _ []string) error {
	var out pylonv1.ListHostSuffixGrantsResponse
	raw, err := a.conn.List(cmd.Context(), grantsPath, nil, "grants", &out)
	if err != nil {
		return err
	}
	if a.json {
		return apiclient.PrintJSON(cmd.OutOrStdout(), raw)
	}
	list := make([]domain.HostGrant, 0, len(out.GetGrants()))
	for _, g := range out.GetGrants() {
		list = append(list, domain.HostGrant{ProjectID: g.GetProjectId(), Suffix: g.GetSuffix(), Sources: g.GetSources()})
	}
	return printGrants(cmd.OutOrStdout(), list)
}

func (a *api) addGrant(cmd *cobra.Command, args, sources []string) error {
	at, err := pathOf(grantsPath, args)
	if err != nil {
		return err
	}
	raw, err := a.conn.Call(cmd.Context(), http.MethodPut, at, &pylonv1.GrantHostSuffixRequest{Sources: sources}, nil)
	return a.printAdded(cmd, raw, err)
}

// remove returns the command that deletes what its arguments name under path.
func (a *api) remove(path string) func(*cobra.Command, []string) error {
	return func(cmd *cobra.Command, args []string) error {
		at, err := pathOf(path, args)
		if err != nil {
			return err
		}
		_, err = a.conn.Call(cmd.Context(), http.MethodDelete, at, nil, nil)
		return err
	}
}

// printAdded prints the answer with --json, and else nothing, like a command on
// the database.
func (a *api) printAdded(cmd *cobra.Command, raw []byte, err error) error {
	if err != nil || !a.json {
		return err
	}
	return apiclient.PrintJSON(cmd.OutOrStdout(), raw)
}

func pathOf(path string, args []string) (string, error) {
	for _, arg := range args {
		if arg == "" {
			return "", errors.New("an argument is empty")
		}
		path += "/" + url.PathEscape(arg)
	}
	return path, nil
}
