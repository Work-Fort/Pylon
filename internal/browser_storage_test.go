// SPDX-License-Identifier: Apache-2.0

package internal_test

import (
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"testing"
)

// browserStorage finds the browser storage APIs by name, so also as a property
// of window, globalThis or self, and in quotes. WorkFort keeps state in a
// service's database: browsers can clear theirs at any time. Comments count
// too, which keeps the rule simple. web/shared-ui/test/no-browser-storage.test.ts
// has the same patterns for the shared UI.
var browserStorage = map[string]*regexp.Regexp{
	"localStorage":   regexp.MustCompile(`\blocalStorage\b`),
	"sessionStorage": regexp.MustCompile(`\bsessionStorage\b`),
	"indexedDB":      regexp.MustCompile(`\bindexedDB\b`),
	"caches":         regexp.MustCompile(`\bcaches\b`),
	"document.cookie": regexp.MustCompile(
		`\bdocument\s*(\?\.|\.)?\s*(\[\s*["'\x60])?\s*cookie\b|\{[^{}]*\bcookie\b[^{}]*\}\s*=\s*(\w+\s*\.\s*)*document\b`),
}

// storageAllowed has the only exception. check.js is no WorkFort app: it probes
// whether a browser lets apps of others store data. It keeps no state, and
// deletes its test database at once. Don't add files that store anything.
var storageAllowed = map[string][]string{
	"routes/check/check.js": {"indexedDB"},
}

// storageUsed returns the names of the storage APIs that source refers to.
func storageUsed(source string) []string {
	var used []string
	for name, pattern := range browserStorage {
		if pattern.MatchString(source) {
			used = append(used, name)
		}
	}
	slices.Sort(used)
	return used
}

// TestNoBrowserStorage checks the scripts that Pylon embeds, and its pages,
// which could have scripts inline.
func TestNoBrowserStorage(t *testing.T) {
	scripts := 0
	seen := map[string][]string{}
	err := fs.WalkDir(os.DirFS("."), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !slices.Contains([]string{".js", ".mjs", ".html"}, path.Ext(name)) {
			return err
		}
		source, err := os.ReadFile(name)
		if err != nil {
			return err
		}
		if path.Ext(name) != ".html" {
			scripts++
		}
		seen[name] = storageUsed(string(source))
		for _, api := range seen[name] {
			if !slices.Contains(storageAllowed[name], api) {
				t.Errorf("internal/%s refers to %s: browser storage is banned, keep state in the database", name, api)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if scripts == 0 {
		t.Fatal("found no scripts to check")
	}
	for name, apis := range storageAllowed {
		for _, api := range apis {
			if !slices.Contains(seen[name], api) {
				t.Errorf("internal/%s no longer uses %s: remove the exception", name, api)
			}
		}
	}
}

func TestStorageUsed(t *testing.T) {
	for source, want := range map[string]string{
		`localStorage.setItem("a", "b")`:       "localStorage",
		`window.localStorage`:                  "localStorage",
		`globalThis["sessionStorage"]`:         "sessionStorage",
		`self.indexedDB.open("a")`:             "indexedDB",
		`await caches.open("a")`:               "caches",
		`const { caches: c } = window`:         "caches",
		`document.cookie = "a=b"`:              "document.cookie",
		`window.document?.cookie`:              "document.cookie",
		`document['cookie']`:                   "document.cookie",
		"document\n  .cookie":                  "document.cookie",
		`const { cookie } = window.document`:   "document.cookie",
		`request("POST", "cookie")`:            "",
		`document.title = cookieName`:          "",
		`const cached = cache.get("storage")`:  "",
		`const { cookie } = options; document`: "",
	} {
		var list []string
		if want != "" {
			list = []string{want}
		}
		if got := storageUsed(source); !slices.Equal(got, list) {
			t.Errorf("storageUsed(%q) = %q, want %q", source, got, list)
		}
	}
}
