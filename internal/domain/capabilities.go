// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"errors"
	"fmt"
)

// MaxCapabilities caps how many entries a service may advertise in each of
// capabilities and capability_base_paths.
const MaxCapabilities = 32

// ErrInvalidCapabilityBasePath is wrapped by every ValidateCapabilityBasePath
// failure.
var ErrInvalidCapabilityBasePath = errors.New("invalid capability_base_paths entry")

// ValidateCapabilityBasePath reports whether a capability_base_paths entry has
// a non-empty name and a non-empty path that passes ValidateCommandsPath's safe
// same-service relative-path rules.
func ValidateCapabilityBasePath(name, path string) error {
	if name == "" {
		return fmt.Errorf("%w: empty capability name", ErrInvalidCapabilityBasePath)
	}
	if path == "" {
		return fmt.Errorf("%w: empty path", ErrInvalidCapabilityBasePath)
	}
	if err := ValidateCommandsPath(path); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidCapabilityBasePath, err)
	}
	return nil
}
