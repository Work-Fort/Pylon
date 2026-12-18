// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// MaxNotificationSounds caps how many notification_sounds entries a service
// may advertise. A manifest with more entries has the whole map dropped.
const MaxNotificationSounds = 8

// notificationSoundPathPrefix is the locked prefix every notification sound
// path must carry (#workfort#1519).
const notificationSoundPathPrefix = "/ui/"

var notificationSoundKeyRE = regexp.MustCompile(`^[a-z0-9_-]{1,32}$`)

// ErrInvalidNotificationSound is wrapped by every ValidateNotificationSoundKey
// and ValidateNotificationSoundPath failure.
var ErrInvalidNotificationSound = errors.New("invalid notification_sounds entry")

// ValidateNotificationSoundKey reports whether k is an acceptable
// notification_sounds key: 1-32 characters of [a-z0-9_-].
func ValidateNotificationSoundKey(k string) error {
	if !notificationSoundKeyRE.MatchString(k) {
		return fmt.Errorf("%w: key %q must match %s", ErrInvalidNotificationSound, k, notificationSoundKeyRE)
	}
	return nil
}

// ValidateNotificationSoundPath reports whether p is an acceptable
// notification_sounds value: a non-empty safe same-service relative path (the
// ValidateCommandsPath rules) that starts with "/ui/", has at least one
// non-empty segment after it and does not end in "/".
func ValidateNotificationSoundPath(p string) error {
	bad := func(reason string) error { return fmt.Errorf("%w: %s", ErrInvalidNotificationSound, reason) }
	if p == "" {
		return bad("empty path")
	}
	if err := ValidateCommandsPath(p); err != nil {
		return bad(strings.TrimPrefix(err.Error(), ErrInvalidCommandsPath.Error()+": "))
	}
	if !strings.HasPrefix(p, notificationSoundPathPrefix) {
		return bad(`must start with "/ui/"`)
	}
	if len(p) == len(notificationSoundPathPrefix) {
		return bad(`must have a path segment after "/ui/"`)
	}
	if strings.HasSuffix(p, "/") {
		return bad(`must not end with "/"`)
	}
	return nil
}
