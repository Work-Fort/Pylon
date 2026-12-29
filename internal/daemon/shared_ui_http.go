// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"net/http"
	"path"
	"strconv"
	"strings"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/Work-Fort/Proto/wire"
	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Pylon/internal/domain"
)

const sharedUIPrefix = "/api/shared-ui/"

// sharedUITypes are the content types by file extension. They don't come from
// the mime package, whose answers depend on the computer.
var sharedUITypes = map[string]string{
	".js":    "text/javascript; charset=utf-8",
	".mjs":   "text/javascript; charset=utf-8",
	".css":   "text/css; charset=utf-8",
	".json":  "application/json",
	".map":   "application/json",
	".svg":   "image/svg+xml",
	".txt":   "text/plain; charset=utf-8",
	".woff2": "font/woff2",
}

// sharedUINotFound answers 404 without letting anything cache it: another
// build of Pylon may have what is asked for.
func sharedUINotFound(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, "404 page not found", http.StatusNotFound)
}

// refuseUncleanSharedUI answers 404 to paths below /api/shared-ui/ that aren't
// written exactly as a file's: with "..", ".", an empty segment, a backslash or
// percent-encoding. http.ServeMux would redirect some of them to a clean path,
// and a build without a file to the same with a slash.
func refuseUncleanSharedUI(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p := r.URL.Path; strings.HasPrefix(p, sharedUIPrefix) {
			build, isBuild := strings.CutPrefix(p, sharedUIPrefix+"builds/")
			if strings.ContainsAny(r.URL.EscapedPath(), `%\`) || strings.TrimSuffix(p, "/") != path.Clean(p) ||
				(isBuild && !strings.Contains(build, "/")) {
				sharedUINotFound(w)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// handleSharedUIManifest says which build this Pylon has, or answers 404 when
// it was built without one.
func handleSharedUIManifest(bundle *domain.SharedUI) http.HandlerFunc {
	if bundle == nil {
		return func(w http.ResponseWriter, _ *http.Request) { sharedUINotFound(w) }
	}
	manifest := &pylonv1.SharedUIManifest{
		BuildId:                         bundle.BuildID,
		AssetBasePath:                   sharedUIPrefix + "builds/" + bundle.BuildID + "/",
		EntryPath:                       bundle.EntryPath,
		EntryIntegrity:                  bundle.EntryIntegrity,
		SupportedShellInterfaceVersions: bundle.ShellInterfaceVersions,
		BuiltWithVoidableUi:             bundle.VoidableUI,
		BuiltWithVoidableTheme:          bundle.VoidableTheme,
	}
	for _, m := range bundle.Modules {
		manifest.Modules = append(manifest.Modules, &pylonv1.SharedUIModule{
			Key: m.Key, ExportPath: m.ExportPath, MinShellInterfaceVersion: m.MinShellInterfaceVersion,
		})
	}
	return func(w http.ResponseWriter, _ *http.Request) {
		body, err := wire.Marshal(manifest)
		if err != nil {
			log.Error("encode shared UI manifest", "err", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeRawJSON(w, http.StatusOK, body)
	}
}

// handleSharedUIFile serves a file of exactly the build this Pylon has. Other
// builds are 404, so that a page never mixes the files of two.
func handleSharedUIFile(bundle *domain.SharedUI) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if bundle == nil || r.PathValue("build_id") != bundle.BuildID {
			sharedUINotFound(w)
			return
		}
		name := r.PathValue("path")
		body, ok := bundle.Files[name]
		if !ok {
			sharedUINotFound(w)
			return
		}
		contentType := sharedUITypes[path.Ext(name)]
		if contentType == "" {
			contentType = "application/octet-stream"
		}
		h := w.Header()
		h.Set("Content-Type", contentType)
		h.Set("X-Content-Type-Options", "nosniff")
		// Private: only for those who may sign in to this Pylon.
		h.Set("Cache-Control", "private, max-age=31536000, immutable")
		h.Set("Content-Length", strconv.Itoa(len(body)))
		w.Write(body) //nolint:errcheck // client went away
	}
}
