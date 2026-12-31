// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	maxCatalogSourceName = 128  // characters
	maxCatalogSourceURL  = 2048 // bytes; PostgreSQL can't index much longer ones
)

// The catalog source that the schema migration of every store adds, once.
const (
	OfficialCatalogSourceID   = "workfort-official"
	OfficialCatalogSourceName = "WorkFort Armory"
	OfficialCatalogSourceURL  = "https://apps.workfort.dev/catalog.json"
)

// CatalogSource is an app catalog that the fort approves.
type CatalogSource struct {
	ID        string
	Name      string
	URL       string
	CreatedAt time.Time
	UpdatedAt time.Time
}

// CatalogSourcePatch changes the fields that aren't nil.
type CatalogSourcePatch struct {
	Name *string
	URL  *string
}

// Normalize trims the fields of p, and reports why one isn't valid. The error
// never repeats a value.
func (p *CatalogSourcePatch) Normalize() error {
	if p.Name != nil {
		name := strings.TrimSpace(*p.Name)
		if err := checkCatalogSourceName(name); err != nil {
			return err
		}
		p.Name = &name
	}
	if p.URL != nil {
		address := strings.TrimSpace(*p.URL)
		if err := checkCatalogSourceURL(address); err != nil {
			return err
		}
		p.URL = &address
	}
	return nil
}

func checkCatalogSourceName(name string) error {
	switch {
	case name == "":
		return errors.New("name is required")
	case utf8.RuneCountInString(name) > maxCatalogSourceName:
		return fmt.Errorf("name must have at most %d characters", maxCatalogSourceName)
	case strings.ContainsFunc(name, unicode.IsControl):
		return errors.New("name must not contain control characters")
	}
	return nil
}

func checkCatalogSourceURL(address string) error {
	if address == "" {
		return errors.New("url is required")
	}
	if len(address) > maxCatalogSourceURL {
		return fmt.Errorf("url must have at most %d bytes", maxCatalogSourceURL)
	}
	if err := CheckHTTPURL("url", address); err != nil {
		return err
	}
	// CheckHTTPURL accepts a port without a host.
	if u, err := url.Parse(address); err != nil || u.Hostname() == "" {
		return errors.New("url must have a host")
	}
	return nil
}
