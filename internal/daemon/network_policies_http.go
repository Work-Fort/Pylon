// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"errors"
	"net/http"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/charmbracelet/log"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/routes"
)

func (h *routeAPI) createPolicy(w http.ResponseWriter, r *http.Request, c routes.Caller) {
	var req pylonv1.CreateNetworkPolicyRequest
	if !readPolicyProto(w, r, &req) {
		return
	}
	p, err := h.reg.CreateNetworkPolicy(r.Context(), req.GetPolicy().GetName(), req.GetPolicy().GetSourceCidrs(), c)
	if err != nil {
		writePolicyErr(w, err)
		return
	}
	writeProto(w, http.StatusCreated, &pylonv1.CreateNetworkPolicyResponse{Policy: policyProto(p)})
}

func (h *routeAPI) getPolicy(w http.ResponseWriter, r *http.Request, c routes.Caller) {
	p, err := h.reg.GetNetworkPolicy(r.Context(), r.PathValue("name"), c)
	if err != nil {
		writePolicyErr(w, err)
		return
	}
	writeProto(w, http.StatusOK, &pylonv1.GetNetworkPolicyResponse{Policy: policyProto(p)})
}

func (h *routeAPI) listPolicies(w http.ResponseWriter, r *http.Request, c routes.Caller) {
	q := r.URL.Query()
	limit, ok := pageLimit(q)
	if !ok {
		writePolicyErr(w, &routes.Error{Code: routes.CodeInvalidPolicy, Message: "limit must be a number.", Field: "limit"})
		return
	}
	list, next, err := h.reg.ListNetworkPolicies(r.Context(), limit, q.Get("page_token"), c)
	if err != nil {
		writePolicyErr(w, err)
		return
	}
	resp := &pylonv1.ListNetworkPoliciesResponse{NextPageToken: next}
	for _, p := range list {
		resp.Policies = append(resp.Policies, policyProto(p))
	}
	writeProto(w, http.StatusOK, resp)
}

func (h *routeAPI) updatePolicy(w http.ResponseWriter, r *http.Request, c routes.Caller) {
	var req pylonv1.UpdateNetworkPolicyRequest
	if !readPolicyProto(w, r, &req) {
		return
	}
	p, err := h.reg.UpdateNetworkPolicy(r.Context(), r.PathValue("name"), req.GetSourceCidrs(), req.GetBaseRevision(), c)
	if err != nil {
		writePolicyErr(w, err)
		return
	}
	writeProto(w, http.StatusOK, &pylonv1.UpdateNetworkPolicyResponse{Policy: policyProto(p)})
}

func (h *routeAPI) deletePolicy(w http.ResponseWriter, r *http.Request, c routes.Caller) {
	if err := h.reg.DeleteNetworkPolicy(r.Context(), r.PathValue("name"), c); err != nil {
		writePolicyErr(w, err)
		return
	}
	writeProto(w, http.StatusOK, &pylonv1.DeleteNetworkPolicyResponse{})
}

func policyProto(p domain.NetworkPolicy) *pylonv1.NetworkPolicy {
	out := &pylonv1.NetworkPolicy{
		Name:      p.Name,
		Revision:  p.Revision,
		CreatedAt: timestamppb.New(p.CreatedAt),
		UpdatedAt: timestamppb.New(p.UpdatedAt),
	}
	for _, n := range p.Networks {
		out.SourceCidrs = append(out.SourceCidrs, n.String())
	}
	return out
}

func readPolicyProto(w http.ResponseWriter, r *http.Request, m proto.Message) bool {
	if msg := decodeProto(w, r, m); msg != "" {
		writePolicyErr(w, &routes.Error{Code: routes.CodeInvalidPolicy, Message: msg})
		return false
	}
	return true
}

func writePolicyErr(w http.ResponseWriter, err error) {
	var re *routes.Error
	if errors.As(err, &re) {
		writeProto(w, routeStatus[re.Code], &pylonv1.NetworkPolicyError{Code: re.Code, Message: re.Message, Field: re.Field})
		return
	}
	log.Error("network policy request failed", "err", err)
	writeError(w, http.StatusInternalServerError, "internal error")
}
