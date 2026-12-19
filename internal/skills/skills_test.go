// SPDX-License-Identifier: Apache-2.0
package skills

import (
	"errors"
	"regexp"
	"strings"
	"testing"
)

var wantSkills = []string{"pylon-admin", "pylon-daemon", "pylon-discovery", "pylon-local", "pylon-ui-health"}

func TestListParsesEverySkill(t *testing.T) {
	all, err := List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	var names []string
	for _, s := range all {
		names = append(names, s.Name)
		if strings.ContainsAny(s.Description, "\t\n") {
			t.Errorf("%s: description must be a single line without tabs", s.Name)
		}
		if !strings.Contains(s.Content, "\n# ") {
			t.Errorf("%s: body has no top-level heading", s.Name)
		}
	}
	if got, want := strings.Join(names, ","), strings.Join(wantSkills, ","); got != want {
		t.Fatalf("skills = %s, want %s", got, want)
	}
}

// Embedded docs ship in a public binary: keep them free of secrets and of
// hostnames other than loopback, container names and example domains.
func TestSkillsHaveNoSecretsOrInternalHosts(t *testing.T) {
	all, err := List()
	if err != nil {
		t.Fatal(err)
	}
	secret := regexp.MustCompile(`\b(sfk|hvk|cbk|flk)_[0-9a-f]{16,}`)
	host := regexp.MustCompile(`https?://([a-zA-Z0-9.-]+)`)
	allowed := regexp.MustCompile(`^(127\.0\.0\.1|localhost|pylon|hive|sharkfin|flow|combine|scope|([a-z0-9-]+\.)*example\.com)$`)
	for _, s := range all {
		if m := secret.FindString(s.Content); m != "" {
			t.Errorf("%s: contains key-like string %q", s.Name, m)
		}
		for _, m := range host.FindAllStringSubmatch(s.Content, -1) {
			if !allowed.MatchString(m[1]) {
				t.Errorf("%s: unexpected host %q", s.Name, m[1])
			}
		}
	}
}

func TestGet(t *testing.T) {
	s, err := Get("pylon-discovery")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if !strings.HasPrefix(s.Content, "---\nname: pylon-discovery\n") {
		t.Errorf("content does not start with front matter: %q", s.Content[:40])
	}

	_, err = Get("nope")
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get(nope) err = %v, want ErrNotFound", err)
	}
	for _, name := range wantSkills {
		if !strings.Contains(err.Error(), name) {
			t.Errorf("error %q does not list %s", err, name)
		}
	}
}

func TestParse(t *testing.T) {
	ok := "---\nname: a\ndescription: b c\n---\n\n# A\n"
	s, err := Parse(ok)
	if err != nil || s.Name != "a" || s.Description != "b c" || s.Content != ok {
		t.Fatalf("Parse(ok) = %+v, %v", s, err)
	}
	for name, raw := range map[string]string{
		"no front matter": "# A\n",
		"unterminated":    "---\nname: a\ndescription: b\n# A\n",
		"no name":         "---\ndescription: b\n---\n# A\n",
		"no description":  "---\nname: a\n---\n# A\n",
		"no body":         "---\nname: a\ndescription: b\n---\n  \n",
		"bad header line": "---\nname: a\ndescription: b\njunk\n---\n# A\n",
	} {
		if _, err := Parse(raw); err == nil {
			t.Errorf("%s: Parse succeeded", name)
		}
	}
}
