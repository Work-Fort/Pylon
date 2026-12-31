// SPDX-License-Identifier: Apache-2.0

// Package telemetry provides the telemetry command, which reads and changes the
// usage telemetry of a running daemon through its API.
package telemetry

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/Work-Fort/Proto/wire"
	"github.com/spf13/cobra"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Pylon/cmd/apiclient"
)

// Name is the name of the parent command.
const Name = "telemetry"

const path = "/api/admin/telemetry"

type command struct {
	conn apiclient.Connection
	json bool
}

// NewCmd returns the telemetry command.
func NewCmd() *cobra.Command {
	var c command
	cmd := &cobra.Command{
		Use:   Name,
		Short: "Read and change the usage telemetry of a running daemon",
		Long: `Read and change the usage telemetry of a running daemon. It is off by default.
A daemon without --telemetry-url has none, and answers 404.

Sign in as an operator with a bearer token in PYLON_TOKEN or --token-file, or
with a client certificate at the mTLS listener.`,
	}
	c.conn.AddFlags(cmd, "url")
	cmd.PersistentFlags().BoolVar(&c.json, "json", false, "Print the JSON of the API")
	cmd.AddCommand(c.get(), c.enable(), c.disable())
	return cmd
}

func (c *command) get() *cobra.Command {
	return &cobra.Command{
		Use:   "get",
		Short: "Print the settings, and a preview of the report",
		Long: `Print the settings, and a preview of the report. While telemetry is off, the
preview is an example with made-up values.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var out pylonv1.GetTelemetrySettingsResponse
			raw, err := c.conn.Call(cmd.Context(), http.MethodGet, path, nil, &out)
			if err != nil {
				return err
			}
			return c.print(cmd.OutOrStdout(), raw, out.GetSettings())
		},
	}
}

func (c *command) enable() *cobra.Command {
	var version uint32
	var revision string
	cmd := &cobra.Command{
		Use:   "enable",
		Short: "Agree to the telemetry, and turn it on",
		Long: `Agree to the telemetry, and turn it on. "pylon telemetry get" shows what would be
sent, and where.

Without the flags, this agrees to the newest consent text and to the configured
destination. Give the values that get printed to be sure that neither has
changed since.`,
		Example: `  pylon telemetry enable
  pylon telemetry enable --consent-version 1 --expected-revision "$REVISION"`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			in := &pylonv1.PatchTelemetrySettingsRequest{Enabled: proto.Bool(true)}
			if cmd.Flags().Changed("consent-version") {
				in.ConsentVersion = &version
			}
			if cmd.Flags().Changed("expected-revision") {
				in.ExpectedDestinationRevision = &revision
			}
			if in.ConsentVersion == nil || in.ExpectedDestinationRevision == nil {
				var now pylonv1.GetTelemetrySettingsResponse
				if _, err := c.conn.Call(cmd.Context(), http.MethodGet, path, nil, &now); err != nil {
					return err
				}
				if in.ConsentVersion == nil {
					in.ConsentVersion = proto.Uint32(now.GetSettings().GetAvailableConsentVersion())
				}
				if in.ExpectedDestinationRevision == nil {
					in.ExpectedDestinationRevision = proto.String(now.GetSettings().GetDestinationRevision())
				}
			}
			return c.patch(cmd, in)
		},
	}
	cmd.Flags().Uint32Var(&version, "consent-version", 0, "Version of the consent text to agree to (default: available_consent_version)")
	cmd.Flags().StringVar(&revision, "expected-revision", "", "Refuse if this isn't the destination_revision (default: the current one)")
	return cmd
}

func (c *command) disable() *cobra.Command {
	return &cobra.Command{
		Use:   "disable",
		Short: "Withdraw the consent, and turn the telemetry off",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return c.patch(cmd, &pylonv1.PatchTelemetrySettingsRequest{Enabled: proto.Bool(false)})
		},
	}
}

func (c *command) patch(cmd *cobra.Command, in *pylonv1.PatchTelemetrySettingsRequest) error {
	var out pylonv1.PatchTelemetrySettingsResponse
	raw, err := c.conn.Call(cmd.Context(), http.MethodPatch, path, in, &out)
	if err != nil {
		return err
	}
	return c.print(cmd.OutOrStdout(), raw, out.GetSettings())
}

func (c *command) print(w io.Writer, raw []byte, s *pylonv1.TelemetrySettings) error {
	if c.json {
		return apiclient.PrintJSON(w, raw)
	}
	fields := []string{
		"enabled", strconv.FormatBool(s.GetEnabled()),
		"consent_version", strconv.FormatUint(uint64(s.GetConsentVersion()), 10),
		"consented_at", apiclient.Time(s.GetConsentedAt()),
		"available_consent_version", strconv.FormatUint(uint64(s.GetAvailableConsentVersion()), 10),
		"destination_origin", s.GetDestinationOrigin(),
		"destination_revision", s.GetDestinationRevision(),
		"last_sent_at", apiclient.Time(s.GetLastSentAt()),
		"preview_is_example", strconv.FormatBool(s.GetPreviewIsExample()),
	}
	preview, err := reportFields("preview.", s.GetPreview())
	if err != nil {
		return err
	}
	return apiclient.PrintFields(w, append(fields, preview...)...)
}

// reportFields returns every field that the report has, with its JSON value. It
// goes by the message, so that a field that is new there is never left out of
// what a person agrees to.
func reportFields(prefix string, report *pylonv1.TelemetryReport) ([]string, error) {
	if report == nil {
		return nil, nil
	}
	raw, err := wire.Marshal(report)
	if err != nil {
		return nil, fmt.Errorf("encode report: %w", err)
	}
	var values map[string]json.RawMessage
	if err := json.Unmarshal(raw, &values); err != nil {
		return nil, fmt.Errorf("encode report: %w", err)
	}
	var fields []string
	known := report.ProtoReflect().Descriptor().Fields()
	for i := range known.Len() {
		name := string(known.Get(i).Name())
		if v, ok := values[name]; ok {
			fields = append(fields, prefix+name, strings.Trim(string(v), `"`))
		}
	}
	return fields, nil
}
