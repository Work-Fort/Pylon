// SPDX-License-Identifier: Apache-2.0
package daemon_test

import (
	"database/sql"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Pylon/internal/testport"
)

func (a *settingsAPI) refuse(token, body string, status int, want string) {
	a.t.Helper()
	if got := a.callAs(token, "PATCH", settingsPath, body, status, nil); !strings.Contains(got, want) {
		a.t.Errorf("%s: %s, want %q", body, got, want)
	}
}

func TestPublicURLMustBeAnOrigin(t *testing.T) {
	a := newSettingsAPI(t)
	for _, bad := range []string{
		"fort.example", "http://fort.example", "https://", "https://fort.example/", "https://fort.example/x", "https://fort.example?",
		"https://fort.example?a=b", "https://fort.example#", "https://fort.example#a", "https://user@fort.example", "https://user:pw@fort.example",
		"https://fort.example:", "https://fort.example:0", "https://fort.example:65536", "https://fort_example!", " https://fort.example", "https://*.example",
	} {
		a.refuse("root", `{"fort_name":"new","public_url":"`+bad+`"}`, http.StatusBadRequest, "public_url must be an absolute https URL")
	}
	for _, good := range []string{"https://fort.example", "https://fort.example:8443", "https://10.0.0.1", "https://[fd00::1]:8443"} {
		if got := a.patch(`{"public_url":"` + good + `"}`); got.GetPublicUrl() != good || got.GetFortName() != "" {
			t.Errorf("after setting %s: %v", good, got)
		}
	}
}

func TestOperatorsChangeAddressSettings(t *testing.T) {
	a := newSettingsAPI(t)
	for _, body := range []string{
		`{"public_url":"https://new.example","app_domain":"apps.example"}`, `{"app_domain":"more.example"}`,
		`{"public_url":"https://pylon.example","app_domain":""}`, `{"public_url":""}`,
	} {
		a.refuse("member", body, http.StatusForbidden, "forbidden")
		var want, got pylonv1.Settings
		a.call("PATCH", settingsPath, body, http.StatusOK, &want)
		a.call("GET", settingsPath, "", http.StatusOK, &got)
		if !proto.Equal(&got, &want) {
			t.Errorf("%s: answered %v, stored %v", body, &want, &got)
		}
	}
	a.call("PATCH", settingsPath, `{"public_url":"https://pylon.example","app_domain":"apps.example"}`, http.StatusOK, nil)
	a.refuse("op", `{"public_url":"bad"}`, http.StatusBadRequest, "public_url must be an absolute https URL")
	var got pylonv1.Settings
	a.call("GET", settingsPath, "", http.StatusOK, &got)
	if got.GetAppDomain() != "apps.example" || got.GetPublicUrl() != "https://pylon.example" {
		t.Errorf("settings = %v", &got)
	}
}

func TestAppDomainNeedsPublicURL(t *testing.T) {
	a := newSettingsAPI(t)
	a.patch(`{"public_url":""}`)
	a.refuse("root", `{"app_domain":"apps.example"}`, http.StatusBadRequest, "while public_url is empty")
	a.patch(`{"public_url":"https://fort.example","app_domain":"apps.test"}`)
	a.refuse("root", `{"public_url":""}`, http.StatusBadRequest, "while app_domain is set")
	a.refuse("root", `{"public_url":"https://fort.apps.test"}`, http.StatusBadRequest, "must not equal, contain or be under")
	a.refuse("root", `{"public_url":"https://pylon.site.example","app_domain":"apps.site.example"}`, http.StatusBadRequest, "same site")
	a.refuse("root", `{"app_domain":"other.fort.example"}`, http.StatusBadRequest, "must not equal, contain or be under")
	a.patch(`{"public_url":"","app_domain":""}`)

	a.admin.LocalAuth = true
	a.patch(`{"app_domain":"apps.example"}`)
}

func TestPublicURLOnHostOfRoutesIsRefused(t *testing.T) {
	a := newSettingsAPI(t)
	port := testport.Free(t)
	id := a.create("fort.example", "", "AUTHENTICATED", port)
	a.refuse("root", `{"fort_name":"new","public_url":"https://fort.example"}`, http.StatusConflict, id)
	var got pylonv1.Settings
	a.call("GET", settingsPath, "", http.StatusOK, &got)
	if got.GetFortName() != "" || got.GetPublicUrl() != "https://pylon.example" {
		t.Errorf("a refused change was stored: %v", &got)
	}
	a.call("DELETE", "/v1/routes/"+id, "", http.StatusOK, nil)
	a.patch(`{"public_url":"https://fort.example"}`)
	a.members["prj"] = "3"
	a.callAs("member", "POST", "/v1/routes", routeBody("fort.example", "", "AUTHENTICATED", port), http.StatusForbidden, nil)
	a.callAs("op", "POST", "/v1/routes", routeBody("fort.example", "", "AUTHENTICATED", port), http.StatusCreated, nil)
}

// A database with routes and app_domain, from before public_url existed.
func TestUpgradeWithoutPublicURL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "p.db")
	old := newSettingsAPIAt(t, path)
	old.patch(`{"app_domain":"apps.example"}`)
	old.members["prj"] = "3"
	port := testport.Free(t)
	wiki, app := old.create("wiki.example", "", "AUTHENTICATED", port), old.create("one.apps.example", "", "TICKET", port)
	old.close()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`ALTER TABLE settings DROP COLUMN public_url`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	a := newSettingsAPIAt(t, path)
	a.members["prj"] = "3"
	for _, id := range []string{wiki, app} {
		if s := a.route(id); s.GetState() != pylonv1.RouteState_ROUTE_STATE_ACTIVE {
			t.Errorf("route %s after the upgrade is %v", id, s)
		}
	}
	a.callAs("member", "POST", "/api/apps/launch", `{"route_id":"`+app+`"}`, http.StatusOK, nil)
	var got pylonv1.Settings
	a.call("PATCH", settingsPath, `{"fort_name":"new","app_domain":"apps.example"}`, http.StatusOK, &got)
	if got.GetAppDomain() != "apps.example" || got.GetPublicUrl() != "" {
		t.Errorf("settings after the upgrade = %v", &got)
	}
	a.refuse("root", `{"app_domain":"other.test"}`, http.StatusBadRequest, "while public_url is empty")
	a.callAs("member", "POST", "/v1/routes", routeBody("new.example", "", "AUTHENTICATED", port), http.StatusForbidden, nil)
	a.callAs("op", "POST", "/v1/routes", routeBody("new.example", "", "AUTHENTICATED", port), http.StatusCreated, nil)

	a.refuse("root", `{"public_url":"https://wiki.example"}`, http.StatusConflict, wiki)
	a.refuse("root", `{"public_url":"https://pylon.apps.example"}`, http.StatusBadRequest, "must not equal, contain or be under")
	// A Pylon started without Combine must still learn its address.
	a.admin.NoAppDomain = "there is no Combine"
	a.patch(`{"public_url":"https://pylon.example"}`)
	a.call("POST", "/v1/routes", routeBody("newer.example", "", "AUTHENTICATED", port), http.StatusCreated, nil)
}

// Changing endpoints tells the Admin while routes are locked, and changing
// settings locks the routes.
func TestSettingsAndEndpointsChangeTogether(t *testing.T) {
	a := newSettingsAPI(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		var wg sync.WaitGroup
		wg.Go(func() {
			for range 30 {
				a.patch(`{"public_url":"https://one.example"}`)
				a.patch(`{"public_url":"https://two.example"}`)
			}
		})
		wg.Go(func() {
			for range 30 {
				a.call("POST", "/api/admin/endpoints", `{"id":"more","project_id":"prj","url":"http://127.0.0.1:1"}`, http.StatusCreated, nil)
				a.call("DELETE", "/api/admin/endpoints/more", "", http.StatusNoContent, nil)
			}
		})
		wg.Wait()
	}()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("deadlock")
	}
}
