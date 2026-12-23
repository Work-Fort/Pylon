// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/charmbracelet/log"
	"github.com/spf13/viper"

	"github.com/Work-Fort/Pylon/internal/config"
)

func TestResolveAppOriginDomain(t *testing.T) {
	const newEnv, oldEnv = "PYLON_APP_ORIGIN_DOMAIN", "PYLON_GAMES_DOMAIN"
	for name, tc := range map[string]struct {
		args   []string
		env    map[string]string
		want   string
		warned bool
	}{
		"unset":                {},
		"flag":                 {args: []string{"--app-origin-domain=a.example"}, want: "a.example"},
		"environment":          {env: map[string]string{newEnv: "a.example"}, want: "a.example"},
		"old flag":             {args: []string{"--games-domain=b.example"}, want: "b.example", warned: true},
		"old environment":      {env: map[string]string{oldEnv: "b.example"}, want: "b.example", warned: true},
		"both flags":           {args: []string{"--games-domain=b.example", "--app-origin-domain=a.example"}, want: "a.example", warned: true},
		"both in environment":  {env: map[string]string{newEnv: "a.example", oldEnv: "b.example"}, want: "a.example", warned: true},
		"old flag beats env":   {args: []string{"--games-domain=b.example"}, env: map[string]string{newEnv: "a.example"}, want: "b.example", warned: true},
		"empty flag beats env": {args: []string{"--app-origin-domain="}, env: map[string]string{oldEnv: "b.example"}, warned: true},
	} {
		t.Run(name, func(t *testing.T) {
			viper.Reset()
			t.Cleanup(viper.Reset)
			t.Setenv(newEnv, "")
			t.Setenv(oldEnv, "")
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			config.InitViper()
			var logs bytes.Buffer
			log.SetOutput(&logs)
			t.Cleanup(func() { log.SetOutput(os.Stderr) })

			cmd := NewCmd()
			if err := cmd.ParseFlags(tc.args); err != nil {
				t.Fatal(err)
			}
			if got := resolveAppOriginDomain(cmd.Flags()); got != tc.want {
				t.Errorf("domain = %q, want %q", got, tc.want)
			}
			want := 0
			if tc.warned {
				want = 1
			}
			if n := strings.Count(logs.String(), "is deprecated"); n != want {
				t.Errorf("%d warnings, want %d: %s", n, want, logs.String())
			}
		})
	}
}
