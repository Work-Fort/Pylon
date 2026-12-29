// SPDX-License-Identifier: Apache-2.0

// Package internal_test guards the direction of Pylon's dependencies.
package internal_test

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const (
	module    = "github.com/Work-Fort/Pylon"
	domainPkg = module + "/internal/domain"
	infraPkg  = module + "/internal/infra"
)

// sharedInfra are the neutral helpers that every outbound adapter may import.
// Anything else in internal/infra is a provider adapter, also a new one.
var sharedInfra = []string{infraPkg + "/failure", infraPkg + "/tlsclient"}

// outboundLibraries reach databases and clouds, which only outbound adapters do.
var outboundLibraries = []string{"database/sql", "modernc.org/sqlite", "github.com/jackc", "github.com/aws"}

// within reports whether the import path imp is pkg or below it.
func within(imp, pkg string) bool {
	return imp == pkg || strings.HasPrefix(imp, pkg+"/")
}

// isStdlib reports whether imp is in the standard library. The go command
// reserves paths without a dot in the first element for it. "C" is cgo.
func isStdlib(imp string) bool {
	first, _, _ := strings.Cut(imp, "/")
	return imp != "C" && !strings.Contains(first, ".")
}

// violation returns the rule that package pkg breaks by importing imp, or "".
// The rules are for non-test files in internal/; only cmd/ wires adapters:
//
//  1. internal/domain imports only the standard library, without database/sql.
//  2. Outside internal/infra, nothing imports an outbound adapter or a library
//     that only those use. It goes through the ports in internal/domain.
//  3. Of Pylon's packages, internal/infra imports only internal/domain and the
//     shared helpers: no application or handler package, and no other adapter.
//
// There are no exceptions. Inbound handlers may import application packages.
func violation(pkg, imp string) string {
	outbound := func(lib string) bool { return within(imp, lib) }
	switch {
	case within(pkg, domainPkg):
		if !isStdlib(imp) || slices.ContainsFunc(outboundLibraries, outbound) {
			return "internal/domain may import only the standard library, without database/sql"
		}
	case within(pkg, infraPkg):
		if !within(imp, module) || within(imp, domainPkg) || slices.Contains(sharedInfra, imp) {
			return ""
		}
		if !within(imp, infraPkg) {
			return "outbound adapters point inward: of Pylon's packages they may import only internal/domain and the shared helpers"
		}
		adapter, _, _ := strings.Cut(strings.TrimPrefix(pkg, infraPkg+"/"), "/")
		if !within(imp, infraPkg+"/"+adapter) {
			return "outbound adapters may not import each other: move shared code to a neutral helper"
		}
	case within(imp, infraPkg) || slices.ContainsFunc(outboundLibraries, outbound):
		return "only cmd/ and internal/infra may use outbound adapters: go through a port in internal/domain"
	}
	return ""
}

func TestNothingGoesAroundThePorts(t *testing.T) {
	// The rules match on the module path, so they'd miss everything after a rename.
	gomod, err := os.ReadFile("../go.mod")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(strings.Split(string(gomod), "\n"), "module "+module) {
		t.Fatalf("go.mod doesn't declare module %s", module)
	}

	checked := map[string]int{}
	err = filepath.WalkDir(".", func(file string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(file, ".go") || strings.HasSuffix(file, "_test.go") {
			return nil
		}
		// The parser ignores build constraints, so this covers every platform.
		f, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		name := path.Join("internal", filepath.ToSlash(file))
		pkg := path.Join(module, path.Dir(name))
		checked[pkg]++
		for _, spec := range f.Imports {
			imp, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return err
			}
			if rule := violation(pkg, imp); rule != "" {
				t.Errorf("%s imports %q: %s", name, imp, rule)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// A moved package would leave its rule with nothing to check.
	for _, pkg := range append([]string{domainPkg, infraPkg + "/sqlite", infraPkg + "/postgres", module + "/internal/daemon"}, sharedInfra...) {
		if checked[pkg] == 0 {
			t.Errorf("found no Go files of %s: update the rules if it moved", pkg)
		}
	}
}

// The guard passes on a clean tree, so this checks that it can fail.
func TestImportRules(t *testing.T) {
	for _, tc := range []struct {
		pkg, imp string
		allowed  bool
	}{
		{"internal/domain", "net/http", true},
		{"internal/domain", "database/sql", false},
		{"internal/domain", "database/sql/driver", false},
		{"internal/domain", "C", false},
		{"internal/domain", "github.com/google/uuid", false},
		{"internal/domain", "github.com/Work-Fort/Proto/wire", false},
		{"internal/domain", module + "/internal/config", false},
		{"internal/domain/sub", "github.com/google/uuid", false},

		{"internal/daemon", module + "/internal/routes", true},
		{"internal/daemon", "github.com/Work-Fort/Proto/wire", true},
		{"internal/daemon", infraPkg + "/sqlite", false},
		{"internal/daemon", infraPkg + "/failure", false},
		{"internal/routes", "database/sql", false},
		{"internal/certs", "modernc.org/sqlite", false},
		{"internal/certs", "github.com/aws/aws-sdk-go-v2/aws", false},
		{"internal/certs", "github.com/jackc/pgx/v5", false},
		{"internal/daemon", infraPkg + "/postgres", false},
		{"internal/new", infraPkg + "/oidc", false},

		{"internal/infra/sqlite", "database/sql", true},
		{"internal/infra/sqlite", "modernc.org/sqlite", true},
		{"internal/infra/postgres", "github.com/jackc/pgx/v5/stdlib", true},
		{"internal/infra/postgres", infraPkg + "/sqlite", false},
		{"internal/infra/route53", "github.com/aws/aws-sdk-go-v2/aws", true},
		{"internal/infra/oidc", domainPkg, true},
		{"internal/infra/oidc", infraPkg + "/tlsclient", true},
		{"internal/infra/hive", infraPkg + "/failure", true},
		{"internal/infra/hive", infraPkg + "/hive/sub", true},
		{"internal/infra/httpprober", infraPkg + "/oidc", false},
		{"internal/infra/new", infraPkg + "/oidc", false},
		{"internal/infra/tlsclient", infraPkg + "/oidc", false},
		{"internal/infra/oidc", module + "/internal/daemon", false},
		{"internal/infra/oidc", module + "/internal/localauth", false},
		{"internal/infra/oidc", module + "/cmd/daemon", false},
	} {
		if rule := violation(module+"/"+tc.pkg, tc.imp); (rule == "") != tc.allowed {
			t.Errorf("%s importing %q: got rule %q, want allowed = %v", tc.pkg, tc.imp, rule, tc.allowed)
		}
	}
}
