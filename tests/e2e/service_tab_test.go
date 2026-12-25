// SPDX-License-Identifier: Apache-2.0
package e2e

import (
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestServiceInItsOwnTab opens a project's service in real browsers, and then a
// page of another origin that tries to reach it.
func TestServiceInItsOwnTab(t *testing.T) {
	for name := range browsers {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			findBrowser(t, name)
			a := startLocalApp(t)
			origin := "http://svc.localhost:" + a.publicPort

			elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/html")
				fmt.Fprintf(w, `<iframe src="%[1]s/framed"></iframe><script>
					const image = new Promise((done) => { const i = new Image(); i.onerror = i.onload = done; i.src = '%[1]s/image'; });
					const fetched = fetch('%[1]s/fetched', { mode: 'no-cors', credentials: 'include' }).catch(() => {});
					addEventListener('load', () => Promise.all([image, fetched]).then(() => { location = '%[1]s/linked'; }));
				</script>`, origin)
			}))
			t.Cleanup(elsewhere.Close)
			service := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/ws" {
					// Closing at once is enough: the page only waits for the upgrade.
					conn, rw, err := http.NewResponseController(w).Hijack()
					if err != nil {
						t.Error(err)
						return
					}
					defer conn.Close()
					rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n" + //nolint:errcheck // test
						"Sec-WebSocket-Accept: " + webSocketAccept(r.Header.Get("Sec-WebSocket-Key")) + "\r\n\r\n")
					rw.Flush()                //nolint:errcheck // test
					io.Copy(io.Discard, conn) //nolint:errcheck // until the page leaves
					return
				}
				w.Header().Set("Content-Type", "text/html")
				fmt.Fprintf(w, `<script>
					if (top !== self) new WebSocket('/ws').onopen = () => { top.location = '%s/'; };
				</script>`, elsewhere.URL)
			}))
			t.Cleanup(service.Close)

			call(t, http.DefaultClient, a.token, "POST", a.base+"/api/admin/endpoints", `{"id":"ep_svc","project_id":"prj","url":"`+service.URL+`"}`, http.StatusCreated)
			var created struct{ Route struct{ ID string } }
			if err := json.Unmarshal(call(t, http.DefaultClient, a.token, "POST", a.base+"/v1/routes", `{"route":{"project_id":"prj","listener":{"protocol":"ROUTE_PROTOCOL_HTTP","port":`+
				a.appPort+`,"match":{"host":"svc.localhost"}},"upstream":{"service_endpoint":{"endpoint_id":"ep_svc"}},"access":{"mode":"ROUTE_ACCESS_MODE_TICKET"}}}`,
				http.StatusCreated), &created); err != nil {
				t.Fatal(err)
			}
			var launch struct {
				LaunchURL string `json:"launch_url"`
			}
			if err := json.Unmarshal(call(t, http.DefaultClient, a.token, "POST", a.base+"/api/apps/launch", `{"route_id":"`+created.Route.ID+`"}`, http.StatusOK), &launch); err != nil {
				t.Fatal(err)
			}

			f := forward(t, a.publicPort, a.appPort, nil, "127.0.0.1", "::1")
			openBrowser(t, name, launch.LaunchURL)
			// The page elsewhere is on another site here, so the browser keeps the
			// cookie from its link: 401 is from the session, 403 from the origin.
			for _, want := range []string{"GET / 200", "GET /ws 101", "GET /framed 403", "GET /image 403", "GET /fetched 403", "GET /linked 401"} {
				f.waitFor(t, want, 1)
			}
		})
	}
}

// webSocketAccept answers the key of a WebSocket handshake (RFC 6455, 4.2.2).
func webSocketAccept(key string) string {
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(sum[:])
}
