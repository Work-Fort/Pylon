// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Pylon/internal/domain"
)

const (
	// stallTimeout ends a download when neither side moves for this long. It
	// replaces any write timeout of the server, which would cut off large files.
	stallTimeout = 60 * time.Second
	fileBuffer   = 64 << 10
)

// BuildAccess is the AppAccess of static bundles: apps decides about the build
// that the route names.
type BuildAccess struct{ Apps domain.AppAccess }

// CheckApp implements AppAccess. Nothing decides about service endpoints yet,
// so nobody may open those.
func (a BuildAccess) CheckApp(ctx context.Context, user string, r *pylonv1.Route) (*pylonv1.RedeemAppTicketResponse, error) {
	if r.GetUpstream().GetStaticBundle() == nil {
		return nil, ErrNoAppAccess
	}
	info, err := a.Apps.CheckApp(ctx, user, routeBuild(r))
	switch {
	case errors.Is(err, domain.ErrNoAppAccess):
		return nil, ErrNoAppAccess
	case errors.Is(err, domain.ErrBuildNotAvailable):
		return nil, ErrBuildGone
	case err != nil:
		return nil, err
	}
	out := &pylonv1.RedeemAppTicketResponse{EntryPoint: info.EntryPoint, Title: info.Title}
	for _, c := range info.Controls {
		out.Controls = append(out.Controls, &pylonv1.AppControl{Input: c.Input, Action: c.Action})
	}
	return out, nil
}

// routeBuild is the build a static bundle route names.
func routeBuild(r *pylonv1.Route) domain.AppBuild {
	sb := r.GetUpstream().GetStaticBundle()
	return domain.AppBuild{ProjectID: r.GetProjectId(), AppID: sb.GetAppId(), Digest: sb.GetDigest()}
}

// serveFile streams one file of the route's build to the user of a session.
func (t *Tickets) serveFile(w http.ResponseWriter, req *http.Request, r *pylonv1.Route, user string) {
	if req.Method != http.MethodGet && req.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeAppError(w, http.StatusMethodNotAllowed, "invalid_request", "Use GET.")
		return
	}
	name := strings.TrimPrefix(req.URL.Path, "/")
	if name == "" {
		if name = r.GetUpstream().GetStaticBundle().GetIndexPath(); name == "" {
			name = "index.html"
		}
	}
	ctx, cancel := context.WithCancel(req.Context())
	defer cancel()
	f, err := t.cfg.Files.OpenAppFile(ctx, domain.AppFileRequest{
		User: user, Build: routeBuild(r), Path: name, Head: req.Method == http.MethodHead,
		Range: req.Header.Get("Range"), IfRange: req.Header.Get("If-Range"),
		IfNoneMatch: strings.Join(req.Header.Values("If-None-Match"), ", "),
	})
	switch {
	case err == nil:
	case req.Context().Err() != nil:
		return // the browser left
	case errors.Is(err, domain.ErrNoAppAccess):
		writeAppError(w, http.StatusNotFound, "no_access", "This file doesn't exist, or you don't have access to it.")
		return
	case errors.Is(err, domain.ErrUnreachable):
		log.Warn("app file request failed", "route", r.GetId(), "err", err)
		writeAppError(w, http.StatusBadGateway, "upstream_unreachable", "A service needed to run the app can't be reached. Try again later.")
		return
	default:
		log.Error("app file request failed", "route", r.GetId(), "err", err)
		writeAppError(w, http.StatusInternalServerError, "internal", "The file could not be read.")
		return
	}
	defer f.Body.Close()
	if f.Status == http.StatusRequestedRangeNotSatisfiable {
		// Its body is the other service's own error text.
		if v := f.Header.Get("Content-Range"); v != "" {
			w.Header().Set("Content-Range", v)
		}
		writeAppError(w, f.Status, "invalid_request", "The file doesn't have the requested range.")
		return
	}
	for k, v := range f.Header {
		w.Header()[k] = v
	}
	if err := t.stream(ctx, cancel, w, f); err != nil {
		if ctx.Err() == nil {
			log.Warn("app file download broke off", "route", r.GetId(), "err", err)
		}
		// The browser must not take a part for the whole file.
		panic(http.ErrAbortHandler)
	}
}

// stream sends f, as long as both sides keep moving.
func (t *Tickets) stream(ctx context.Context, cancel context.CancelFunc, w http.ResponseWriter, f *domain.AppFile) error {
	rc := http.NewResponseController(w)
	// extend gives the browser time for the next write. The check comes after
	// the new deadline: when the route is removed, live.kill cancels first and
	// then sets a deadline in the past, which must stay.
	extend := func() error {
		if err := rc.SetWriteDeadline(time.Now().Add(t.stall)); err != nil {
			return err
		}
		return ctx.Err()
	}
	if err := extend(); err != nil {
		return err
	}
	w.WriteHeader(f.Status)
	watch := time.AfterFunc(t.stall, cancel)
	defer watch.Stop()
	buf := make([]byte, fileBuffer)
	for {
		watch.Reset(t.stall)
		n, rerr := f.Body.Read(buf)
		watch.Stop()
		if n > 0 {
			if err := extend(); err != nil {
				return err
			}
			if _, err := w.Write(buf[:n]); err != nil {
				return err
			}
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return rerr
		}
	}
	if err := extend(); err != nil {
		return err
	}
	if err := rc.Flush(); err != nil {
		return err
	}
	// The connection may serve more requests.
	return rc.SetWriteDeadline(time.Time{})
}
