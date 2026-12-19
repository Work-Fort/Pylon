// SPDX-License-Identifier: Apache-2.0

// Package skills holds the agent-readable skills embedded in the pylon binary
// and served by `pylon skills list` and `pylon skills show`.
package skills

import (
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"
)

//go:embed *.md
var files embed.FS

// Skill is one embedded skill.
type Skill struct {
	// Name is the front-matter name; it equals the file name without ".md".
	Name string
	// Description is the one-line front-matter description.
	Description string
	// Content is the whole Markdown file, front matter included.
	Content string
}

// List returns every embedded skill sorted by name.
func List() ([]Skill, error) {
	entries, err := fs.ReadDir(files, ".")
	if err != nil {
		return nil, err
	}
	out := make([]Skill, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || path.Ext(e.Name()) != ".md" {
			continue
		}
		raw, err := files.ReadFile(e.Name())
		if err != nil {
			return nil, err
		}
		s, err := Parse(string(raw))
		if err != nil {
			return nil, fmt.Errorf("skill %s: %w", e.Name(), err)
		}
		if want := strings.TrimSuffix(e.Name(), ".md"); s.Name != want {
			return nil, fmt.Errorf("skill %s: front-matter name %q does not match the file name", e.Name(), s.Name)
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// ErrNotFound is wrapped by Get when no skill has the requested name.
var ErrNotFound = errors.New("unknown skill")

// Get returns the skill called name.
func Get(name string) (Skill, error) {
	all, err := List()
	if err != nil {
		return Skill{}, err
	}
	names := make([]string, len(all))
	for i, s := range all {
		if s.Name == name {
			return s, nil
		}
		names[i] = s.Name
	}
	return Skill{}, fmt.Errorf("%w %q (available: %s)", ErrNotFound, name, strings.Join(names, ", "))
}

// Parse reads a skill file: a "---" delimited front matter with single-line
// "name:" and "description:" keys, followed by a non-empty Markdown body.
func Parse(raw string) (Skill, error) {
	text := strings.ReplaceAll(raw, "\r\n", "\n")
	rest, ok := strings.CutPrefix(text, "---\n")
	if !ok {
		return Skill{}, errors.New(`missing front matter: file must start with "---"`)
	}
	header, body, ok := strings.Cut(rest, "\n---\n")
	if !ok {
		return Skill{}, errors.New(`unterminated front matter: missing closing "---"`)
	}
	s := Skill{Content: raw}
	for _, line := range strings.Split(header, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			return Skill{}, fmt.Errorf("invalid front-matter line %q", line)
		}
		value = strings.TrimSpace(value)
		switch strings.TrimSpace(key) {
		case "name":
			s.Name = value
		case "description":
			s.Description = value
		}
	}
	switch {
	case s.Name == "":
		return Skill{}, errors.New("front matter has no name")
	case s.Description == "":
		return Skill{}, errors.New("front matter has no description")
	case strings.TrimSpace(body) == "":
		return Skill{}, errors.New("skill has no body")
	}
	return s, nil
}
