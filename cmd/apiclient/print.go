// SPDX-License-Identifier: Apache-2.0
package apiclient

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"

	"google.golang.org/protobuf/types/known/timestamppb"
)

// PrintJSON prints an answer that Call returned.
func PrintJSON(w io.Writer, raw []byte) error {
	_, err := fmt.Fprintf(w, "%s\n", raw)
	return err
}

// PrintFields prints key=value lines. fields holds a key and a value in turn.
func PrintFields(w io.Writer, fields ...string) error {
	for i := 0; i+1 < len(fields); i += 2 {
		if _, err := fmt.Fprintf(w, "%s=%s\n", fields[i], printable(fields[i+1])); err != nil {
			return err
		}
	}
	return nil
}

// PrintTable prints aligned columns below a header. An empty cell is a dash.
func PrintTable(w io.Writer, header []string, rows [][]string) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, strings.Join(header, "\t")); err != nil {
		return err
	}
	for _, row := range rows {
		cells := make([]string, len(row))
		for i, cell := range row {
			if cells[i] = printable(cell); cell == "" {
				cells[i] = "-"
			}
		}
		if _, err := fmt.Fprintln(tw, strings.Join(cells, "\t")); err != nil {
			return err
		}
	}
	return tw.Flush()
}

// Time formats a timestamp; a missing one is empty.
func Time(ts *timestamppb.Timestamp) string {
	if ts == nil {
		return ""
	}
	return ts.AsTime().Format(time.RFC3339)
}

// printable replaces control characters: some values come from the services that
// Pylon probes, and must not drive the terminal or break the layout.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return unicode.ReplacementChar
		}
		return r
	}, s)
}
