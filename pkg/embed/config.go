// SPDX-License-Identifier: Apache-2.0
package embed

import (
	"cmp"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Pylon/cmd/assembly"
	"github.com/Work-Fort/Pylon/cmd/database"
	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/startup"
)

// Config configures a Module. Pylon reads none of it from flags, environment
// variables or a config file. Errors may name an option by its flag of the
// daemon, such as --hive-url for HiveURL.
type Config struct {
	// Version is the Pylon release; "dev" if empty.
	Version string
	// FortID goes into the log messages. Optional.
	FortID string

	// DatabaseURL is the postgres:// URL of Pylon's own database, with a role
	// of its own. Set either it or DBPath.
	DatabaseURL string
	// DBPath is a SQLite file, which is created if it doesn't exist.
	DBPath string

	// OIDCIssuer is required without LocalAuth, and so is an audience:
	// OIDCClientID, OIDCAudiences or both.
	OIDCIssuer string
	// OIDCJWKSURL replaces the discovery document of the issuer. Optional.
	OIDCJWKSURL string
	// OIDCClientID is advertised for sign-in and accepted as an audience.
	OIDCClientID  string
	OIDCAudiences []string
	// OIDCScopes are advertised with OIDCClientID. Default: openid, profile,
	// email and groups.
	OIDCScopes []string
	// OIDCCACert is a PEM file to trust besides the system's roots. Optional.
	OIDCCACert string
	// JWKSCacheFile is a second place for the issuer's keys, which the database
	// always keeps for a start without the issuer. Optional, and only with DBPath:
	// with DatabaseURL, Pylon writes no files.
	JWKSCacheFile string
	// LocalAuth signs in the one user that pylon local-init created in the
	// SQLite database. The OIDC fields don't go with it.
	LocalAuth bool
	// BootstrapAdmins become super admins at the first start: [user:]<username>,
	// sub:<id>, mtls:<name> or group:<name>. Ignored after that.
	BootstrapAdmins []string

	// PublicURL, PollInterval, ProbeTimeout and Services seed an empty
	// database. FortName and AppDomain are stored if that setting was never
	// set. After that the database counts, and these are ignored.
	FortName     string
	PublicURL    string
	AppDomain    string // needs PublicURL and CombineURL
	PollInterval string // default 10s
	ProbeTimeout string // default 5s
	Services     []ServiceSeed

	// ProbeCACert is a PEM file to trust for health probes besides the system's
	// roots; default OIDCCACert. It doesn't go with ProbeTransport.
	ProbeCACert string
	// ProbeTransport sends the health probes of all services, for example to
	// the handlers of other modules in this process. Optional.
	ProbeTransport http.RoundTripper

	// HiveURL is where team membership comes from. Without it only operators
	// manage routes. It needs HiveCert and HiveKey.
	HiveURL, HiveCert, HiveKey, HiveCACert string
	// CombineURL decides about launched apps and serves their files. It needs
	// CombineCert and CombineKey.
	CombineURL, CombineCert, CombineKey, CombineCACert string
	// NexusURL is the Nexus whose VM endpoints Pylon follows; several are
	// separated by commas. It needs NexusCert and NexusKey.
	NexusURL, NexusCert, NexusKey, NexusCACert string
	// NexusSecretFile has the signing secret of Nexus's webhooks. It needs a
	// name with the source nexus in EndpointSources.
	NexusSecretFile string
	// EndpointSources maps the name in a client certificate to the endpoint
	// source that it may write.
	EndpointSources map[string]string

	// RoutePrivateAddresses are the addresses that routes may listen on besides
	// loopback. Stored like FortName.
	RoutePrivateAddresses []string
	// RoutePolicies are network policies, as ref=cidr|cidr,ref2=cidr. Stored if
	// the database never held any.
	RoutePolicies string
	// RouteCertDir has certificates as <host>.crt and <host>.key.
	RouteCertDir string
	// RouteUpstreamCA is a PEM file for services with the internal CA source.
	RouteUpstreamCA string
	// BundleDir has the static bundles of routes.
	BundleDir string
	// AppSessionTTL is how long a browser may use an opened app; default 12h.
	AppSessionTTL string
	// ReservedPorts are the ports of the program itself, which routes can't
	// take. Pylon can't know them.
	ReservedPorts []uint32

	// ReleaseFeed and TelemetryURL are only used while an admin has update
	// notices or usage telemetry on.
	ReleaseFeed  string
	TelemetryURL string

	// MaintenanceNoticeFortID is the ID of this fort in signed maintenance notices.
	// Without it every notice is refused; FortID doesn't stand in for it.
	MaintenanceNoticeFortID string
	// MaintenanceNoticeKeys are trusted to sign maintenance notices. Without any,
	// nobody can publish one.
	MaintenanceNoticeKeys []MaintenanceNoticeKey
	// MaintenanceNoticeSenders are client certificates, each as mtls:<name>, that
	// may send signed maintenance notices from the first start on, and do nothing
	// else. Grants and groups in the database can neither widen nor remove that.
	// They need MaintenanceNoticeFortID, MaintenanceNoticeKeys and MTLS, and none
	// can be in BootstrapAdmins.
	MaintenanceNoticeSenders []string

	// MTLS makes Module.MTLSHandler available. Optional.
	MTLS *MTLSConfig

	// Logger gets the messages about starting and stopping. What Pylon logs
	// while it serves goes to the default logger of
	// github.com/charmbracelet/log, and so does everything without a Logger.
	Logger *slog.Logger
}

// ModuleConfig is Config under the name that the modules of a fort share.
type ModuleConfig = Config

// ServiceSeed is a service to list from the first start on.
type ServiceSeed struct {
	Name string
	URL  string // required
	// ProbeURL is where to probe it, if not at URL.
	ProbeURL string
	// HealthPath replaces /ui/health.
	HealthPath string
	Label      string
}

// MaintenanceNoticeKey is a public key of an operator who signs maintenance notices.
type MaintenanceNoticeKey struct {
	// KeyID is what a notice names the key by. Every key has another one.
	KeyID string
	// Issuer is the stable name of who signs, the same after a key rotation.
	Issuer    string
	PublicKey ed25519.PublicKey
	// AllowWildcard also accepts notices that are for every fort ("*").
	AllowWildcard bool
}

// MTLSConfig says which client certificates to accept.
type MTLSConfig struct {
	// CertFile and KeyFile are the server's, in PEM.
	CertFile, KeyFile string
	// ClientCAFile has the CAs of client certificates, in PEM.
	ClientCAFile string
	// SANSuffix is the DNS SAN after the caller's name. If empty, the common
	// name identifies the caller.
	SANSuffix string
	// PolicyFile replaces ClientCAFile and SANSuffix with a policy for each
	// issuer, as --mtls-issuer-policy-file does.
	PolicyFile string
}

// options checks c and returns it as the startup options of the daemon.
func (c Config) options() (assembly.Options, error) {
	fail := func(format string, args ...any) (assembly.Options, error) {
		return assembly.Options{}, fmt.Errorf(format, args...)
	}
	issuer, jwksURL, clientID := strings.TrimSpace(c.OIDCIssuer), strings.TrimSpace(c.OIDCJWKSURL), strings.TrimSpace(c.OIDCClientID)
	switch {
	case c.DBPath == "" && c.DatabaseURL == "":
		return fail("DatabaseURL or DBPath is required")
	case c.DBPath != "" && c.DatabaseURL != "":
		return fail("DatabaseURL cannot be combined with DBPath: choose one database")
	case c.LocalAuth && c.DatabaseURL != "":
		return fail("LocalAuth cannot be combined with DatabaseURL: single-host installs use SQLite")
	case c.JWKSCacheFile != "" && c.DatabaseURL != "":
		return fail("JWKSCacheFile cannot be combined with DatabaseURL: the PostgreSQL database keeps the issuer's keys")
	case c.LocalAuth && issuer+jwksURL+clientID != "":
		return fail("LocalAuth cannot be combined with OIDCIssuer, OIDCJWKSURL or OIDCClientID")
	case !c.LocalAuth && issuer == "":
		return fail("OIDCIssuer is required")
	case !c.LocalAuth && clientID == "" && len(c.OIDCAudiences) == 0:
		return fail("at least one OIDC audience (OIDCClientID or OIDCAudiences) is required")
	case c.ProbeCACert != "" && c.ProbeTransport != nil:
		return fail("ProbeCACert cannot be combined with ProbeTransport, which decides itself whom to trust")
	}
	db, err := database.Choose(c.DBPath, c.DatabaseURL, "")
	if err != nil {
		return assembly.Options{}, err
	}

	var sources []string
	for _, name := range slices.Sorted(maps.Keys(c.EndpointSources)) {
		if strings.Contains(name, "=") {
			return fail("EndpointSources: the name %q must not contain '='", name)
		}
		sources = append(sources, name+"="+c.EndpointSources[name])
	}
	var errs []error
	list := func(field string, values []string) string {
		for _, v := range values {
			if strings.TrimSpace(v) == "" || strings.Contains(v, ",") {
				errs = append(errs, fmt.Errorf("%s: %q must not be empty or contain a comma", field, v))
			}
		}
		return strings.Join(values, ",")
	}

	logger := c.Logger
	if logger == nil {
		logger = slog.New(log.Default())
	}
	if c.FortID != "" {
		logger = logger.With("fort_id", c.FortID)
	}
	o := assembly.Options{
		Embedded: true,
		Logger:   logger,
		Version:  cmp.Or(c.Version, "dev"),
		DB:       db,

		OIDCIssuer:     issuer,
		OIDCJWKSURL:    jwksURL,
		OIDCClientID:   clientID,
		OIDCAudiences:  list("OIDCAudiences", c.OIDCAudiences),
		OIDCScopes:     list("OIDCScopes", c.OIDCScopes),
		OIDCCACert:     c.OIDCCACert,
		JWKSCacheFile:  c.JWKSCacheFile,
		LocalAuth:      c.LocalAuth,
		BootstrapAdmin: list("BootstrapAdmins", c.BootstrapAdmins),

		FortName:        c.FortName,
		PublicURL:       c.PublicURL,
		AppOriginDomain: c.AppDomain,
		AppOriginFlag:   "app-origin-domain",
		PollInterval:    cmp.Or(c.PollInterval, startup.DefaultPollInterval),
		ProbeTimeout:    cmp.Or(c.ProbeTimeout, startup.DefaultProbeTimeout),

		ProbeCACert:    c.ProbeCACert,
		ProbeTransport: c.ProbeTransport,

		HiveURL: c.HiveURL, HiveCert: c.HiveCert, HiveKey: c.HiveKey, HiveCACert: c.HiveCACert,
		CombineURL: c.CombineURL, CombineCert: c.CombineCert, CombineKey: c.CombineKey, CombineCACert: c.CombineCACert,
		NexusURLs: c.NexusURL, NexusCert: c.NexusCert, NexusKey: c.NexusKey, NexusCACert: c.NexusCACert,
		NexusSecretFile: c.NexusSecretFile,
		EndpointSources: list("EndpointSources", sources),

		RouteAddrs:      list("RoutePrivateAddresses", c.RoutePrivateAddresses),
		RoutePolicies:   c.RoutePolicies,
		RouteCertDir:    c.RouteCertDir,
		RouteUpstreamCA: c.RouteUpstreamCA,
		BundleDir:       c.BundleDir,
		AppSessionTTL:   cmp.Or(c.AppSessionTTL, startup.DefaultAppSessionTTL),
		ReservedPorts:   c.ReservedPorts,

		ReleaseFeed:  c.ReleaseFeed,
		TelemetryURL: c.TelemetryURL,

		MaintenanceNoticeFortID:  c.MaintenanceNoticeFortID,
		MaintenanceNoticeSenders: list("MaintenanceNoticeSenders", c.MaintenanceNoticeSenders),
	}
	for _, k := range c.MaintenanceNoticeKeys {
		o.MaintenanceNoticeKeys = append(o.MaintenanceNoticeKeys, domain.MaintenanceNoticeKey(k))
	}
	for i, s := range c.Services {
		if strings.TrimSpace(s.URL) == "" {
			errs = append(errs, fmt.Errorf("Services: entry %d has no URL", i+1))
		}
		o.Services = append(o.Services, startup.ServiceConfig{
			Name: s.Name, URL: s.URL, ProbeURL: s.ProbeURL, HealthPath: s.HealthPath, Label: s.Label,
		})
	}
	if c.MTLS != nil {
		o.MTLSHandler = true
		o.MTLSCert, o.MTLSKey, o.MTLSCACert = c.MTLS.CertFile, c.MTLS.KeyFile, c.MTLS.ClientCAFile
		o.MTLSSANSuffix, o.MTLSPolicyFile = c.MTLS.SANSuffix, c.MTLS.PolicyFile
	}
	return o, errors.Join(errs...)
}
