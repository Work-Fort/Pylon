// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"time"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/forticon"
)

// maxFortIconBody limits the uploaded picture.
const maxFortIconBody = 2 << 20 // 2 MiB

// registerFortIcon adds the API for the custom icon of the fort. It is not under
// /api/admin/, where the role fort_icon allows nothing.
func (a *Admin) registerFortIcon(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/fort-icon", requireClaims(a.getFortIcon))
	mux.HandleFunc("PUT /api/fort-icon", a.require(domain.RoleFortIcon, a.putFortIcon))
	mux.HandleFunc("DELETE /api/fort-icon", a.require(domain.RoleFortIcon, a.deleteFortIcon))
}

// loadFortIcon reads what the service list says about the icon.
func (a *Admin) loadFortIcon(ctx context.Context) error {
	a.iconMu.Lock()
	defer a.iconMu.Unlock()
	icon, err := a.store.GetFortIcon(ctx)
	switch {
	case errors.Is(err, domain.ErrNotFound):
		a.setFortIcon(nil)
	case err != nil:
		return err
	default:
		a.setFortIcon(&icon)
	}
	return nil
}

func (a *Admin) setFortIcon(icon *domain.FortIcon) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.fortIcon = icon
}

// fortIconInfo describes the icon to a caller with this role, from memory.
func (a *Admin) fortIconInfo(role domain.Role) *pylonv1.FortIconInfo {
	a.mu.RLock()
	icon := a.fortIcon
	a.mu.RUnlock()
	info := &pylonv1.FortIconInfo{CanEdit: role.Allows(domain.RoleFortIcon)}
	if icon != nil {
		info.Sha256 = &icon.SHA256
		info.UpdatedAt = timestamppb.New(icon.UpdatedAt)
		for _, size := range domain.FortIconSizes() {
			info.Sizes = append(info.Sizes, uint32(size))
		}
	}
	return info
}

// fortIconSize reads the required ?size= query parameter.
func fortIconSize(r *http.Request) (int, bool) {
	values := r.URL.Query()["size"]
	if len(values) != 1 {
		return 0, false
	}
	// Compared as text, so that "016" and "+16" are refused.
	i := slices.IndexFunc(domain.FortIconSizes(), func(size int) bool { return strconv.Itoa(size) == values[0] })
	if i < 0 {
		return 0, false
	}
	return domain.FortIconSizes()[i], true
}

// getFortIcon serves one picture. Its callers are signed in, so that a browser
// that still has the picture gets 401, and not 304, after they sign out.
func (a *Admin) getFortIcon(w http.ResponseWriter, r *http.Request) {
	size, ok := fortIconSize(r)
	if !ok {
		writeError(w, http.StatusBadRequest, "size must be 16, 24, 32, 48, 64, 128, 256 or 512")
		return
	}
	png, sha256, err := a.store.GetFortIconImage(r.Context(), size)
	if errors.Is(err, domain.ErrNotFound) {
		writeError(w, http.StatusNotFound, "no fort icon is set")
		return
	}
	if err != nil {
		writeStoreError(w, err)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "image/png")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	h.Set("Cache-Control", "private, no-cache")
	h.Set("ETag", fmt.Sprintf(`"%s-%d"`, sha256, size))
	// It answers If-None-Match by the ETag.
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(png))
}

func (a *Admin) putFortIcon(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxFortIconBody))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "the picture must be at most 2 MiB")
			return
		}
		writeError(w, http.StatusBadRequest, "invalid request body: "+err.Error())
		return
	}

	// One at a time, also because decoding takes much memory.
	a.iconMu.Lock()
	defer a.iconMu.Unlock()
	images, sha256, err := forticon.Normalize(body)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	claims, _ := ClaimsFromContext(r.Context())
	icon, err := a.store.PutFortIcon(r.Context(), sha256, principalOf(claims), images)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	a.setFortIcon(&icon)
	writeProto(w, http.StatusOK, a.fortIconInfo(domain.RoleFortIcon)) // at least
}

// deleteFortIcon removes the icon. It is idempotent.
func (a *Admin) deleteFortIcon(w http.ResponseWriter, r *http.Request) {
	a.iconMu.Lock()
	defer a.iconMu.Unlock()
	if err := a.store.DeleteFortIcon(r.Context()); err != nil {
		writeStoreError(w, err)
		return
	}
	a.setFortIcon(nil)
	w.WriteHeader(http.StatusNoContent)
}

// principalOf names the caller as a grant would: sub:<subject> or mtls:<name>.
func principalOf(c domain.Claims) string {
	if c.AuthMethod == domain.AuthMTLS {
		return domain.PrincipalMTLS + ":" + c.Username
	}
	return "sub:" + c.Subject
}
