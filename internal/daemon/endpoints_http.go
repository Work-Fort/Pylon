// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"errors"
	"io"
	"net/http"
	"strings"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/Work-Fort/Proto/wire"
	"github.com/charmbracelet/log"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/routes"
)

// sourceOf returns the endpoint source that the caller's client certificate
// stands for, or "". A token never stands for one, whatever name it carries.
func sourceOf(c domain.Claims, sources map[string]string) string {
	if c.AuthMethod != domain.AuthMTLS {
		return ""
	}
	return sources[c.Username]
}

func (h *routeAPI) createEntry(w http.ResponseWriter, r *http.Request, c routes.Caller) {
	var req pylonv1.CreateEndpointRequest
	if !readEntryProto(w, r, &req) {
		return
	}
	e, err := h.reg.CreateEndpointEntry(r.Context(), req.GetEndpoint(), c)
	if err != nil {
		writeEntryErr(w, err)
		return
	}
	writeProto(w, http.StatusCreated, &pylonv1.CreateEndpointResponse{Endpoint: e})
}

func (h *routeAPI) getEntry(w http.ResponseWriter, r *http.Request, c routes.Caller) {
	e, err := h.reg.GetEndpoint(r.Context(), r.PathValue("id"), c)
	if err != nil {
		writeEntryErr(w, err)
		return
	}
	writeProto(w, http.StatusOK, &pylonv1.GetEndpointResponse{Endpoint: e})
}

func (h *routeAPI) listEntries(w http.ResponseWriter, r *http.Request, c routes.Caller) {
	q := r.URL.Query()
	limit, ok := pageLimit(q)
	if !ok {
		writeEntryErr(w, &routes.Error{Code: routes.CodeInvalidEndpoint, Message: "limit must be a number.", Field: "limit"})
		return
	}
	list, next, err := h.reg.FindEndpoints(r.Context(), &pylonv1.ListEndpointsRequest{
		ProjectId: q.Get("project_id"), Source: q.Get("source"), SourceRef: q.Get("source_ref"),
		Limit: limit, PageToken: q.Get("page_token"),
	}, c)
	if err != nil {
		writeEntryErr(w, err)
		return
	}
	writeProto(w, http.StatusOK, &pylonv1.ListEndpointsResponse{Endpoints: list, NextPageToken: next})
}

func (h *routeAPI) updateEntry(w http.ResponseWriter, r *http.Request, c routes.Caller) {
	var req pylonv1.UpdateEndpointRequest
	if !readEntryProto(w, r, &req) {
		return
	}
	e, err := h.reg.UpdateEndpoint(r.Context(), r.PathValue("id"), req.GetEndpoint(), req.GetBaseRevision(), c)
	if err != nil {
		writeEntryErr(w, err)
		return
	}
	writeProto(w, http.StatusOK, &pylonv1.UpdateEndpointResponse{Endpoint: e})
}

func (h *routeAPI) disableEntry(w http.ResponseWriter, r *http.Request, c routes.Caller) {
	var req pylonv1.SetEndpointDisabledRequest
	if !readEntryProto(w, r, &req) {
		return
	}
	e, err := h.reg.SetEndpointDisabled(r.Context(), r.PathValue("id"), req.Disabled, c)
	if err != nil {
		writeEntryErr(w, err)
		return
	}
	writeProto(w, http.StatusOK, &pylonv1.SetEndpointDisabledResponse{Endpoint: e})
}

func (h *routeAPI) deleteEntry(w http.ResponseWriter, r *http.Request, c routes.Caller) {
	if err := h.reg.DeleteEndpoint(r.Context(), r.PathValue("id"), c); err != nil {
		writeEntryErr(w, err)
		return
	}
	writeProto(w, http.StatusOK, &pylonv1.DeleteEndpointResponse{})
}

func readEntryProto(w http.ResponseWriter, r *http.Request, m proto.Message) bool {
	if msg := decodeProto(w, r, m); msg != "" {
		writeEntryErr(w, &routes.Error{Code: routes.CodeInvalidEndpoint, Message: msg})
		return false
	}
	return true
}

func writeEntryErr(w http.ResponseWriter, err error) {
	var re *routes.Error
	if errors.As(err, &re) {
		writeProto(w, routeStatus[re.Code], &pylonv1.EndpointError{Code: re.Code, Message: re.Message, Field: re.Field})
		return
	}
	log.Error("endpoint request failed", "err", err)
	writeError(w, http.StatusInternalServerError, "internal error")
}

// VMEvents takes the lifecycle webhooks of Nexus.
type VMEvents interface {
	// Verify checks the Standard Webhooks signature of a request.
	Verify(body []byte, h http.Header) error
	// Nudge asks for a new listing of the VMs soon. It doesn't wait.
	Nudge()
}

// handleVMEvent accepts Nexus's signed events, only from Nexus's own
// certificate. An event only prompts a new listing, because events can be lost,
// repeated or out of order; nothing is stored from it.
func handleVMEvent(events VMEvents, sources map[string]string) http.HandlerFunc {
	return requireClaims(func(w http.ResponseWriter, r *http.Request) {
		claims, _ := ClaimsFromContext(r.Context())
		if sourceOf(claims, sources) != domain.SourceNexus {
			writeError(w, http.StatusForbidden, "only Nexus can send its events")
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestBody))
		if err != nil {
			writeError(w, http.StatusBadRequest, "the request could not be read")
			return
		}
		if err := events.Verify(body, r.Header); err != nil {
			log.Warn("refused a Nexus event", "err", err)
			writeError(w, http.StatusUnauthorized, "the signature is not valid")
			return
		}
		var ev nexusv1.VmEvent
		typ, _, err := wire.UnmarshalStandardWebhook(body, nil)
		if err == nil && strings.HasPrefix(typ, "vm.") {
			if _, _, err = wire.UnmarshalStandardWebhook(body, &ev); err == nil {
				log.Debug("Nexus event", "type", typ, "vm", ev.GetVmId())
				events.Nudge()
			}
		}
		if err != nil {
			writeError(w, http.StatusBadRequest, "the request is not a valid event")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
}
