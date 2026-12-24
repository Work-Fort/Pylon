// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"testing"

	"github.com/spf13/viper"

	"github.com/Work-Fort/Pylon/internal/config"
)

func TestResolveAppOriginDomain(t *testing.T) {
	const newEnv, oldEnv = "PYLON_APP_ORIGIN_DOMAIN", "PYLON_GAMES_DOMAIN"
	for name, tc := range map[string]struct {
		args []string
		env  map[string]string
		want string
		flag string
	}{
		"unset":                {},
		"flag":                 {args: []string{"--app-origin-domain=a.example"}, want: "a.example", flag: originFlag},
		"environment":          {env: map[string]string{newEnv: "a.example"}, want: "a.example", flag: originFlag},
		"old flag":             {args: []string{"--games-domain=b.example"}, want: "b.example", flag: deprecatedOriginFlag},
		"old environment":      {env: map[string]string{oldEnv: "b.example"}, want: "b.example", flag: deprecatedOriginFlag},
		"both flags":           {args: []string{"--games-domain=b.example", "--app-origin-domain=a.example"}, want: "a.example", flag: originFlag},
		"both in environment":  {env: map[string]string{newEnv: "a.example", oldEnv: "b.example"}, want: "a.example", flag: originFlag},
		"old flag beats env":   {args: []string{"--games-domain=b.example"}, env: map[string]string{newEnv: "a.example"}, want: "b.example", flag: deprecatedOriginFlag},
		"empty flag beats env": {args: []string{"--app-origin-domain="}, env: map[string]string{oldEnv: "b.example"}},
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
			cmd := NewCmd()
			if err := cmd.ParseFlags(tc.args); err != nil {
				t.Fatal(err)
			}
			if got, flag := resolveAppOriginDomain(cmd.Flags()); got != tc.want || (got != "" && flag != tc.flag) {
				t.Errorf("domain = %q from %q, want %q from %q", got, flag, tc.want, tc.flag)
			}
		})
	}
}
