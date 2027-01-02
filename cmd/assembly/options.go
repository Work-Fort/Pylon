// SPDX-License-Identifier: Apache-2.0
package assembly

import (
	"net/http"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Pylon/cmd/database"
	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/usage"
	"github.com/Work-Fort/Pylon/internal/startup"
)

// Options are the startup options of a Pylon, under the names of the daemon's
// flags. Lists are comma-separated, as in the flags.
type Options struct {
	// Version is the Pylon release (cmd.Root().Version, "dev" when unset).
	Version       string
	Bind          string
	Port          int
	FortName      string
	PublicURL     string
	OIDCIssuer    string
	OIDCJWKSURL   string
	OIDCClientID  string
	OIDCAudiences string
	OIDCScopes    string
	OIDCCACert    string
	ProbeCACert   string
	JWKSCacheFile string
	PollInterval  string
	ProbeTimeout  string
	MetricsAddr   string
	ReleaseFeed   string
	TelemetryURL  string
	BundleVersion string

	// MaintenanceNoticeFortID and MaintenanceNoticeKeys say which signed
	// maintenance notices to accept: none without both.
	MaintenanceNoticeFortID string
	MaintenanceNoticeKeys   []domain.MaintenanceNoticeKey
	// MaintenanceNoticeSenders are client certificates, as mtls:<name>, that may
	// send those notices and do nothing else, whatever the stored policy says.
	MaintenanceNoticeSenders string

	LocalAuth       bool
	DB              database.Database
	BootstrapAdmin  string
	MTLSPort        int
	MTLSAddr        string
	MTLSCert        string
	MTLSKey         string
	MTLSCACert      string
	MTLSSANSuffix   string
	MTLSPolicyFile  string
	AppOriginDomain string
	AppOriginFlag   string // the name AppOriginDomain was given under
	AppSessionTTL   string
	RouteAddrs      string
	BundleDir       string
	RoutePolicies   string
	RouteCertDir    string
	RouteSecretFile string
	RouteACMECACert string
	RouteUpstreamCA string
	RouteChallenges string
	HiveURL         string
	HiveCert        string
	HiveKey         string
	HiveCACert      string
	NexusURLs       string
	NexusCert       string
	NexusKey        string
	NexusCACert     string
	NexusIdentities string
	NexusSecretFile string
	EndpointSources string
	CombineURL      string
	CombineCert     string
	CombineKey      string
	CombineCACert   string
	Sharkfin        usage.Config
	Flow            usage.Config

	LocalAppPort       int
	LocalAppPublicPort int

	// Services seed an empty database.
	Services []startup.ServiceConfig

	// Embedded says that another program runs this Pylon and owns its
	// listeners. It passes the same seeds at every start, so that isn't worth a
	// warning.
	Embedded bool
	// MTLSHandler builds the mTLS server also without an address.
	MTLSHandler bool
	// ReservedPorts are ports that routes can't take, besides Pylon's own.
	ReservedPorts []uint32
	// ProbeTransport sends the health probes, in place of a transport that
	// trusts ProbeCACert. Optional.
	ProbeTransport http.RoundTripper
	// Logger gets the messages about starting and stopping. Nil: the default
	// logger of the process.
	Logger Logger
}

// Logger is the part of *slog.Logger that Pylon's start uses.
type Logger interface {
	Info(msg string, args ...any)
	Warn(msg string, args ...any)
	Error(msg string, args ...any)
}

func (o Options) log() Logger {
	if o.Logger != nil {
		return o.Logger
	}
	return processLogger{}
}

// processLogger is the default logger at the time of each message. Helper makes
// it report the caller's line, not its own.
type processLogger struct{}

func (processLogger) Info(msg string, args ...any)  { log.Helper(); log.Info(msg, args...) }
func (processLogger) Warn(msg string, args ...any)  { log.Helper(); log.Warn(msg, args...) }
func (processLogger) Error(msg string, args ...any) { log.Helper(); log.Error(msg, args...) }
