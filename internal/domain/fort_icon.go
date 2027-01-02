// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"slices"
	"time"
)

// fortIconSizes are the widths and heights in pixels that a fort icon is stored in.
var fortIconSizes = []int{16, 24, 32, 48, 64, 128, 256, 512}

// FortIconSizes returns the sizes of every fort icon, ascending.
func FortIconSizes() []int { return slices.Clone(fortIconSizes) }

// FortIcon describes the custom icon of the fort, without its pictures.
type FortIcon struct {
	// SHA256 identifies the pictures, as lowercase hex.
	SHA256    string
	UpdatedAt time.Time
	// UpdatedBy is who set it: sub:<subject> or mtls:<name>.
	UpdatedBy string
}

// FortIconImages are the PNGs of a fort icon by size. They have all FortIconSizes.
type FortIconImages map[int][]byte
