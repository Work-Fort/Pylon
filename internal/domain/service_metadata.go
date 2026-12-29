// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"errors"
	"fmt"
	"regexp"
)

// MaxEntityPrefixes caps how many distinct entity_prefixes a service may
// advertise. A manifest with more has the whole list dropped.
const MaxEntityPrefixes = 32

var (
	entityPrefixRE = regexp.MustCompile(`^[a-z][a-z0-9]{0,30}_$`)
	iconRE         = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
)

var (
	// ErrInvalidEntityPrefix is wrapped by every ValidateEntityPrefix failure.
	ErrInvalidEntityPrefix = errors.New("invalid entity prefix")
	// ErrInvalidIcon is wrapped by every ValidateIcon failure.
	ErrInvalidIcon = errors.New("invalid icon")
)

// ValidateEntityPrefix reports whether p is an acceptable entity ID prefix,
// such as "wi_": a lowercase letter, up to 30 of [a-z0-9] and an underscore.
func ValidateEntityPrefix(p string) error {
	if !entityPrefixRE.MatchString(p) {
		return fmt.Errorf("%w: %.64q must match %s", ErrInvalidEntityPrefix, p, entityPrefixRE)
	}
	return nil
}

// ValidateIcon reports whether s is an acceptable symbolic icon key, such as
// "git-branch". Markup, paths and URLs never are.
func ValidateIcon(s string) error {
	if !iconRE.MatchString(s) {
		return fmt.Errorf("%w: %.64q must match %s", ErrInvalidIcon, s, iconRE)
	}
	return nil
}
