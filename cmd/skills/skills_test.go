// SPDX-License-Identifier: Apache-2.0
package skills

import (
	"bytes"
	"strings"
	"testing"
)

func run(t *testing.T, args ...string) (string, error) {
	t.Helper()
	cmd := NewCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

func TestList(t *testing.T) {
	out, err := run(t, "list")
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) < 5 {
		t.Fatalf("list printed %d lines, want at least 5:\n%s", len(lines), out)
	}
	for _, l := range lines {
		name, desc, ok := strings.Cut(l, "\t")
		if !ok || !strings.HasPrefix(name, "pylon-") || desc == "" {
			t.Errorf("line %q is not name<TAB>description", l)
		}
	}
}

func TestShow(t *testing.T) {
	out, err := run(t, "show", "pylon-daemon")
	if err != nil {
		t.Fatalf("show: %v", err)
	}
	if !strings.HasPrefix(out, "---\nname: pylon-daemon\n") || !strings.Contains(out, "/v1/health") {
		t.Errorf("unexpected output:\n%s", out)
	}
}

func TestShowUnknown(t *testing.T) {
	_, err := run(t, "show", "nope")
	if err == nil {
		t.Fatal("show nope succeeded")
	}
	if !strings.Contains(err.Error(), `unknown skill "nope"`) || !strings.Contains(err.Error(), "pylon-discovery") {
		t.Errorf("error %q should name the skill and list the available ones", err)
	}
}

func TestShowNeedsOneArg(t *testing.T) {
	if _, err := run(t, "show"); err == nil {
		t.Fatal("show without a name succeeded")
	}
}
