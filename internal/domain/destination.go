// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

var (
	// ErrDestinationRevision is returned when a request to turn a feature on
	// doesn't name the destination revision that the operator saw, or when any
	// other request names one.
	ErrDestinationRevision = errors.New("invalid expected_destination_revision")
	// ErrDestinationChanged is returned when a request to turn a feature on names
	// another destination revision than the current one.
	ErrDestinationChanged = errors.New("the destination changed since the settings were loaded: load them again")
)

// Destination is what an operator may see of the configured address that a
// feature contacts once it is turned on.
type Destination struct {
	// Origin is that of the address. The rest of it may hold secrets.
	Origin string
	// Revision is random. It stands for the whole address and the time that it
	// was configured, so it is a new one when an earlier address comes back.
	Revision string
}

// HTTPSOrigin returns the origin of u, as https://host or https://host:port,
// with a lowercase host and without the default port. It refuses a URL that
// isn't absolute, isn't https or has credentials, and never repeats it.
func HTTPSOrigin(u *url.URL) (string, error) {
	host := strings.ToLower(u.Hostname())
	if u.Scheme != "https" || host == "" {
		return "", errors.New("must be an absolute https URL")
	}
	if u.User != nil {
		return "", errors.New("must not contain credentials")
	}
	if strings.Contains(host, ":") { // IPv6, maybe with a zone
		host = "[" + strings.ReplaceAll(host, "%", "%25") + "]"
	}
	if p := u.Port(); p != "" {
		port, err := strconv.ParseUint(p, 10, 16)
		if err != nil {
			return "", errors.New("must have a valid port")
		}
		if port != 443 {
			host += ":" + strconv.FormatUint(port, 10)
		}
	}
	return "https://" + host, nil
}

// ParseHTTPSOrigin is HTTPSOrigin for the URL raw.
func ParseHTTPSOrigin(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("must be an absolute https URL") // err repeats raw
	}
	return HTTPSOrigin(u)
}

// CheckExpectedRevision returns ErrDestinationRevision unless revision, where
// nil means absent, fits a request that turns a feature on or doesn't. It must
// be there and not empty to turn one on, and must be absent otherwise.
func CheckExpectedRevision(on bool, revision *string) error {
	switch {
	case !on && revision != nil:
		return fmt.Errorf("%w: it is only for turning this on", ErrDestinationRevision)
	case on && (revision == nil || *revision == ""):
		return fmt.Errorf("%w: turning this on needs the destination_revision that was shown with destination_origin", ErrDestinationRevision)
	}
	return nil
}
