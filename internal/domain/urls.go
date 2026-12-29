// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// CheckHTTPURL reports why value can't be the address of a service. The error
// names field and never repeats value.
func CheckHTTPURL(field, value string) error {
	u, err := url.Parse(value)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%s must be an absolute http or https URL", field)
	}
	if u.User != nil {
		return fmt.Errorf("%s must not contain credentials", field)
	}
	return nil
}

// CheckPublicURL reports why raw can't be the setting public_url: it must be an
// https origin and nothing more.
func CheckPublicURL(raw string) error {
	u, err := url.Parse(raw)
	if err == nil && u.Scheme == "https" && strings.EqualFold(raw, "https://"+u.Host) && ValidHost(u.Hostname()) {
		// The host without a port, or with a valid one.
		if !strings.HasSuffix(u.Host, ":"+u.Port()) {
			return nil
		}
		if p, err := strconv.ParseUint(u.Port(), 10, 16); err == nil && p > 0 {
			return nil
		}
	}
	return errors.New("public_url must be an absolute https URL without path, query, fragment or credentials, such as https://fort.example")
}
