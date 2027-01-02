// SPDX-License-Identifier: Apache-2.0
package daemon_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	combinev1 "github.com/Work-Fort/Proto/gen/go/workfort/combine/v1"
	commonv1 "github.com/Work-Fort/Proto/gen/go/workfort/common/v1"
	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"google.golang.org/protobuf/proto"
)

// bodies are the Proto types of an endpoint's JSON bodies. A nil request means
// that the endpoint reads no JSON body.
type bodies struct{ request, response proto.Message }

// typedEndpoints lists the endpoints whose bodies have a Proto type. Keys are
// the registered pattern, or "Receiver.function > handler" for the paths on app
// hosts that Pylon dispatches by hand.
var typedEndpoints = map[string]bodies{
	"GET /api/discovery": {nil, &pylonv1.DiscoveryResponse{}},
	"GET /api/services":  {nil, &pylonv1.ServiceList{}},

	"GET /api/shared-ui/manifest": {nil, &pylonv1.SharedUIManifest{}},

	"GET /v1/health": {nil, &pylonv1.PylonHealth{}},

	"GET /api/admin/services":        {nil, &pylonv1.ListServiceRecordsResponse{}},
	"POST /api/admin/services":       {&pylonv1.ServiceSpec{}, &pylonv1.ServiceRecord{}},
	"POST /api/admin/services/probe": {&pylonv1.ProbeServiceRequest{}, &pylonv1.ProbeServiceResponse{}},
	"GET /api/admin/services/{id}":   {nil, &pylonv1.ServiceRecord{}},
	"PUT /api/admin/services/{id}":   {&pylonv1.ServiceSpec{}, &pylonv1.ServiceRecord{}},

	"GET /api/admin/policy/grants":                  {nil, &pylonv1.ListPolicyGrantsResponse{}},
	"POST /api/admin/policy/grants":                 {&pylonv1.CreatePolicyGrantRequest{}, &pylonv1.PolicyGrant{}},
	"GET /api/admin/policy/groups":                  {nil, &pylonv1.ListPolicyGroupMembersResponse{}},
	"POST /api/admin/policy/groups/{group}/members": {&pylonv1.AddPolicyGroupMemberRequest{}, &pylonv1.PolicyGroupMember{}},

	"GET /api/admin/endpoints":  {nil, &pylonv1.ListAdminEndpointsResponse{}},
	"POST /api/admin/endpoints": {&pylonv1.AdminEndpoint{}, &pylonv1.AdminEndpoint{}},

	"GET /api/admin/settings":         {nil, &pylonv1.Settings{}},
	"PATCH /api/admin/settings":       {&pylonv1.PatchSettingsRequest{}, &pylonv1.Settings{}},
	"GET /api/admin/telemetry":        {nil, &pylonv1.GetTelemetrySettingsResponse{}},
	"PATCH /api/admin/telemetry":      {&pylonv1.PatchTelemetrySettingsRequest{}, &pylonv1.PatchTelemetrySettingsResponse{}},
	"GET /api/admin/update-notices":   {nil, &pylonv1.GetUpdateNoticesResponse{}},
	"PATCH /api/admin/update-notices": {&pylonv1.PatchUpdateNoticesRequest{}, &pylonv1.PatchUpdateNoticesResponse{}},

	"GET /api/admin/ceremony-origins":         {nil, &pylonv1.ListCeremonyOriginsResponse{}},
	"POST /api/admin/ceremony-origins":        {&pylonv1.CreateCeremonyOriginRequest{}, &pylonv1.CreateCeremonyOriginResponse{}},
	"GET /api/admin/ceremony-origins/{id}":    {nil, &pylonv1.GetCeremonyOriginResponse{}},
	"PUT /api/admin/ceremony-origins/{id}":    {&pylonv1.UpdateCeremonyOriginRequest{}, &pylonv1.UpdateCeremonyOriginResponse{}},
	"DELETE /api/admin/ceremony-origins/{id}": {&pylonv1.DeleteCeremonyOriginRequest{}, &pylonv1.DeleteCeremonyOriginResponse{}},

	"GET /api/admin/certificate-renewal": {nil, &commonv1.CertificateRenewalDescriptor{}},
	"PUT /api/admin/certificate-renewal": {&commonv1.CertificateRenewalDescriptor{}, &commonv1.CertificateRenewalDescriptor{}},

	"PUT /api/fort-icon": {nil, &pylonv1.FortIconInfo{}}, // the request is the picture

	"PUT /api/admin/maintenance-notices/{id}": {&pylonv1.SignedMaintenanceNotice{}, &pylonv1.PutMaintenanceNoticeResponse{}},
	"GET /api/maintenance-notices":            {nil, &pylonv1.ListMaintenanceNoticesResponse{}},

	"GET /api/catalog-sources":              {nil, &pylonv1.ListCatalogSourcesResponse{}},
	"GET /api/admin/catalog-sources":        {nil, &pylonv1.ListCatalogSourcesResponse{}},
	"POST /api/admin/catalog-sources":       {&pylonv1.CreateCatalogSourceRequest{}, &pylonv1.CatalogSource{}},
	"GET /api/admin/catalog-sources/{id}":   {nil, &pylonv1.CatalogSource{}},
	"PATCH /api/admin/catalog-sources/{id}": {&pylonv1.PatchCatalogSourceRequest{}, &pylonv1.CatalogSource{}},

	"POST /v1/routes":        {&pylonv1.CreateRouteRequest{}, &pylonv1.CreateRouteResponse{}},
	"GET /v1/routes":         {nil, &pylonv1.ListRoutesResponse{}},
	"GET /v1/routes/{id}":    {nil, &pylonv1.GetRouteResponse{}},
	"PATCH /v1/routes/{id}":  {&pylonv1.UpdateRouteRequest{}, &pylonv1.UpdateRouteResponse{}},
	"DELETE /v1/routes/{id}": {nil, &pylonv1.DeleteRouteResponse{}},

	"POST /v1/network-policies":          {&pylonv1.CreateNetworkPolicyRequest{}, &pylonv1.CreateNetworkPolicyResponse{}},
	"GET /v1/network-policies":           {nil, &pylonv1.ListNetworkPoliciesResponse{}},
	"GET /v1/network-policies/{name}":    {nil, &pylonv1.GetNetworkPolicyResponse{}},
	"PATCH /v1/network-policies/{name}":  {&pylonv1.UpdateNetworkPolicyRequest{}, &pylonv1.UpdateNetworkPolicyResponse{}},
	"DELETE /v1/network-policies/{name}": {nil, &pylonv1.DeleteNetworkPolicyResponse{}},

	"POST /v1/endpoints":              {&pylonv1.CreateEndpointRequest{}, &pylonv1.CreateEndpointResponse{}},
	"GET /v1/endpoints":               {nil, &pylonv1.ListEndpointsResponse{}},
	"GET /v1/endpoints/{id}":          {nil, &pylonv1.GetEndpointResponse{}},
	"PATCH /v1/endpoints/{id}":        {&pylonv1.UpdateEndpointRequest{}, &pylonv1.UpdateEndpointResponse{}},
	"PUT /v1/endpoints/{id}/disabled": {&pylonv1.SetEndpointDisabledRequest{}, &pylonv1.SetEndpointDisabledResponse{}},
	"DELETE /v1/endpoints/{id}":       {nil, &pylonv1.DeleteEndpointResponse{}},

	// The PUT of an internal suffix and the DELETEs have everything in the path.
	"GET /v1/host-suffix-grants":                          {nil, &pylonv1.ListHostSuffixGrantsResponse{}},
	"PUT /v1/host-suffix-grants/{project_id}/{suffix}":    {&pylonv1.GrantHostSuffixRequest{}, &pylonv1.GrantHostSuffixResponse{}},
	"DELETE /v1/host-suffix-grants/{project_id}/{suffix}": {nil, &pylonv1.RevokeHostSuffixResponse{}},
	"GET /v1/internal-suffixes":                           {nil, &pylonv1.ListInternalSuffixesResponse{}},
	"PUT /v1/internal-suffixes/{suffix}":                  {nil, &pylonv1.AddInternalSuffixResponse{}},
	"DELETE /v1/internal-suffixes/{suffix}":               {nil, &pylonv1.RemoveInternalSuffixResponse{}},
	"GET /v1/certificate-settings":                        {nil, &pylonv1.GetCertificateSettingsResponse{}},
	"PATCH /v1/certificate-settings":                      {&pylonv1.UpdateCertificateSettingsRequest{}, &pylonv1.UpdateCertificateSettingsResponse{}},

	"POST /api/apps/launch":   {&pylonv1.CreateAppLaunchRequest{}, &pylonv1.CreateAppLaunchResponse{}},
	"POST /api/arcade/launch": {&pylonv1.CreateGameLaunchRequest{}, &pylonv1.CreateGameLaunchResponse{}},

	"POST /v1/browser-checks":     {&pylonv1.CreateBrowserCheckRequest{}, &pylonv1.CreateBrowserCheckResponse{}},
	"GET /v1/browser-checks/{id}": {nil, &pylonv1.GetBrowserCheckResponse{}},

	"POST /v1/preview-targets": {&pylonv1.CreatePreviewTargetRequest{}, &pylonv1.CreatePreviewTargetResponse{}},
	"POST /v1/previews":        {&pylonv1.CreatePreviewRequest{}, &pylonv1.CreatePreviewResponse{}},

	// Below /.well-known/workfort/preview-launch/ on the hosts of previews.
	"Previews.serveLaunch > redeem": {&pylonv1.RedeemPreviewTicketRequest{}, &pylonv1.RedeemPreviewTicketResponse{}},

	// Below /.well-known/workfort/app-launch/ and app-state/ on app hosts.
	"Tickets.serveLaunch > redeem": {&pylonv1.RedeemAppTicketRequest{}, &pylonv1.RedeemAppTicketResponse{}},
	"stateCall.serve > load":       {&combinev1.LoadAppStateRequest{}, &combinev1.LoadAppStateResponse{}},
	"stateCall.serve > begin":      {&combinev1.BeginAppStateWriteRequest{}, &combinev1.BeginAppStateWriteResponse{}},
	"stateCall.serve > complete":   {&combinev1.CompleteAppStateWriteRequest{}, &combinev1.CompleteAppStateWriteResponse{}},
	"stateCall.serve > upload":     {nil, &combinev1.UploadAppStateFileResponse{}}, // the request is the file
}

const (
	noContent    = "no body"
	noThemeType  = "theme: stored and served as opaque JSON, which common.v1 ThemePayload would restrict"
	oauthBody    = "local sign-in: the body is defined by OAuth 2.0 and OpenID Connect"
	notJSON      = "not JSON"
	noBody       = "no body: errors are AppAccessError"
	targetsOwn   = "the preview target's own HTTP and WebSocket"
	superNoMatch = "404 for unknown policy paths"
)

// untypedEndpoints is the allowlist of endpoints without a Proto type, with
// the reason. Give a new endpoint a Proto type rather than an entry here.
var untypedEndpoints = map[string]string{
	"GET /metrics": notJSON,

	"GET /api/shared-ui/builds/{build_id}/{path...}": notJSON,

	"DELETE /api/admin/services/{id}": noContent,

	"GET /api/theme":          noThemeType,
	"GET /api/admin/theme":    noThemeType,
	"PUT /api/admin/theme":    noThemeType,
	"DELETE /api/admin/theme": noThemeType,

	"/api/admin/policy/":                                          superNoMatch,
	"DELETE /api/admin/policy/grants/{id}":                        noContent,
	"DELETE /api/admin/policy/groups/{group}/members/{principal}": noContent,

	"DELETE /api/admin/endpoints/{id}": noContent,

	"DELETE /api/admin/catalog-sources/{id}": noContent,

	"DELETE /api/admin/certificate-renewal": noContent,

	"GET /api/fort-icon":    notJSON,
	"DELETE /api/fort-icon": noContent,

	"POST /api/maintenance-notices/{id}/dismiss": "the request is DismissMaintenanceNoticeRequest, answered without a body",

	"DELETE /v1/preview-targets/{preview_ref}": noContent,
	"DELETE /v1/previews/{id}":                 noContent,
	"/v1/previews/{id}/proxy":                  targetsOwn,
	"/v1/previews/{id}/proxy/{path...}":        targetsOwn,
	"Previews.serveLaunch > returnCookie":      noBody,

	"POST /v1/webhooks/nexus": "a Standard Webhooks envelope around nexus.v1 VmEvent, answered without a body",

	"/.well-known/openid-configuration": oauthBody,
	"/.well-known/jwks.json":            oauthBody,
	"/oauth2/authorize":                 oauthBody,
	"/oauth2/token":                     oauthBody,

	"stateCall.serve > download": notJSON,

	// The check page and its files, and requests that have no bodies at all.
	"GET /.well-known/workfort/browser-check/":       notJSON,
	"POST /.well-known/workfort/browser-check/start": noBody,
	"browserChecks.serve > setCookie":                noBody,
	"browserChecks.serve > returnCookie":             noBody,
	"browserChecks.serve > pass":                     noBody,
	"browserChecks.serve > fail":                     noBody,
}

// dynamicRegistrations are the registrations whose pattern isn't a constant.
var dynamicRegistrations = map[string]string{
	"NewServer: mux.Handle(path, h)": "ServerConfig.Public: its map[string]http.Handler literals are scanned instead",
}

// dispatchers are the functions that pick a handler by path themselves, with
// the methods they call that aren't endpoints.
var dispatchers = map[string][]string{
	"Tickets.serveLaunch":  nil,
	"stateCall.serve":      {"method"},
	"browserChecks.serve":  {"update"},
	"Previews.serveLaunch": nil,
}

// TestEndpointsHaveProtoTypes fails when an HTTP endpoint is registered that
// is neither in typedEndpoints nor in untypedEndpoints.
func TestEndpointsHaveProtoTypes(t *testing.T) {
	src := scanSource(t, "../../internal", "../../cmd")

	for key, pos := range src.endpoints {
		_, typed := typedEndpoints[key]
		_, untyped := untypedEndpoints[key]
		switch {
		case typed && untyped:
			t.Errorf("%s is listed as both typed and untyped", key)
		case !typed && !untyped:
			t.Errorf("%s: endpoint %q has no Proto type: add it to typedEndpoints, or to untypedEndpoints with a reason", pos, key)
		}
	}
	for what, pos := range src.dynamic {
		if dynamicRegistrations[what] == "" {
			t.Errorf("%s: can't tell the pattern of %q: use a constant pattern", pos, what)
		}
	}

	for key, b := range typedEndpoints {
		if src.endpoints[key] == "" {
			t.Errorf("typedEndpoints has %q, which is not registered", key)
		}
		if b.response == nil {
			t.Errorf("%s: typed without a response type", key)
		}
		// Readers adopt the generated type first.
		if b.request != nil && !src.protoTypes[string(b.request.ProtoReflect().Descriptor().Name())] {
			t.Errorf("%s: no code uses the request type %T", key, b.request)
		}
	}
	for key, reason := range untypedEndpoints {
		if src.endpoints[key] == "" {
			t.Errorf("untypedEndpoints has %q, which is not registered", key)
		}
		if reason == "" {
			t.Errorf("%s: untyped without a reason", key)
		}
	}
	for what := range dynamicRegistrations {
		if src.dynamic[what] == "" {
			t.Errorf("dynamicRegistrations has %q, which is gone", what)
		}
	}
	for name := range dispatchers {
		if !src.dispatchers[name] {
			t.Errorf("dispatchers has %q, which is gone", name)
		}
	}
}

// TestEndpointScanFindsEveryForm checks the scan itself, so that the test above
// can't pass by finding nothing.
func TestEndpointScanFindsEveryForm(t *testing.T) {
	src := newSource()
	src.scanPackage(t, map[string]string{"a.go": `package p
const base = "/new"
func register(mux *http.ServeMux, p string) {
	mux.HandleFunc("GET /literal", nil)
	mux.Handle("POST " + base + "/joined", nil)
	mux.HandleFunc(p, nil)
	http.HandleFunc("/default-mux", nil)
}
func public() map[string]http.Handler { return map[string]http.Handler{other: nil} }
func (c *stateCall) serve() { if c.method("GET") { c.added() } }
`, "b.go": `package p
const other = "/other-file"
`})
	for _, want := range []string{"GET /literal", "POST /new/joined", "/default-mux", "/other-file", "stateCall.serve > added"} {
		if src.endpoints[want] == "" {
			t.Errorf("did not find %q", want)
		}
	}
	if len(src.endpoints) != 5 {
		t.Errorf("found %v, want 5 endpoints", src.endpoints)
	}
	if src.dynamic["register: mux.HandleFunc(p, nil)"] == "" {
		t.Errorf("did not report the dynamic pattern: %v", src.dynamic)
	}
}

// source is what the scan found, with the position of each finding.
type source struct {
	endpoints   map[string]string
	dynamic     map[string]string
	dispatchers map[string]bool
	protoTypes  map[string]bool // names used from generated packages
}

func newSource() *source {
	return &source{map[string]string{}, map[string]string{}, map[string]bool{}, map[string]bool{}}
}

// scanSource scans the non-test Go files below roots.
func scanSource(t *testing.T, roots ...string) *source {
	t.Helper()
	packages := map[string]map[string]string{} // files by directory
	for _, root := range roots {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			dir := filepath.Dir(path)
			if packages[dir] == nil {
				packages[dir] = map[string]string{}
			}
			packages[dir][path] = ""
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	src := newSource()
	for _, files := range packages {
		src.scanPackage(t, files)
	}
	return src
}

// scanPackage scans the files of one package. A file with empty content is
// read from disk.
func (s *source) scanPackage(t *testing.T, files map[string]string) {
	t.Helper()
	fset := token.NewFileSet()
	var parsed []*ast.File
	for name, content := range files {
		var src any
		if content != "" {
			src = content
		}
		f, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		parsed = append(parsed, f)
	}

	consts := map[string]ast.Expr{}
	for _, f := range parsed {
		ast.Inspect(f, func(n ast.Node) bool {
			if d, ok := n.(*ast.GenDecl); ok && d.Tok == token.CONST {
				for _, spec := range d.Specs {
					v := spec.(*ast.ValueSpec)
					for i, value := range v.Values {
						consts[v.Names[i].Name] = value
					}
				}
			}
			return true
		})
	}

	for _, f := range parsed {
		for _, decl := range f.Decls {
			name, recv := "", ""
			if fn, ok := decl.(*ast.FuncDecl); ok {
				name = fn.Name.Name
				if fn.Recv != nil {
					typ := strings.TrimPrefix(types.ExprString(fn.Recv.List[0].Type), "*")
					name = typ + "." + name
					if len(fn.Recv.List[0].Names) > 0 {
						recv = fn.Recv.List[0].Names[0].Name
					}
				}
			}
			s.scanDecl(fset, decl, name, recv, consts)
		}
	}
}

func (s *source) scanDecl(fset *token.FileSet, decl ast.Decl, name, recv string, consts map[string]ast.Expr) {
	skip, dispatches := dispatchers[name]
	if dispatches {
		s.dispatchers[name] = true
	}
	add := func(pattern ast.Expr, whole ast.Node, what string) {
		pos := fset.Position(whole.Pos()).String()
		if p, ok := constString(pattern, consts); ok {
			s.endpoints[p] = pos
		} else {
			s.dynamic[name+": "+what] = pos
		}
	}
	ast.Inspect(decl, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.SelectorExpr:
			if pkg, ok := n.X.(*ast.Ident); ok && strings.HasSuffix(pkg.Name, "v1") {
				s.protoTypes[n.Sel.Name] = true
			}
		case *ast.CompositeLit:
			if n.Type == nil || types.ExprString(n.Type) != "map[string]http.Handler" {
				return true
			}
			for _, e := range n.Elts {
				if kv, ok := e.(*ast.KeyValueExpr); ok {
					add(kv.Key, kv, "map key "+types.ExprString(kv.Key))
				}
			}
		case *ast.CallExpr:
			sel, ok := n.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if (sel.Sel.Name == "Handle" || sel.Sel.Name == "HandleFunc") && len(n.Args) == 2 {
				add(n.Args[0], n, types.ExprString(n))
			}
			if x, ok := sel.X.(*ast.Ident); dispatches && ok && x.Name == recv && !contains(skip, sel.Sel.Name) {
				s.endpoints[name+" > "+sel.Sel.Name] = fset.Position(n.Pos()).String()
			}
		}
		return true
	})
}

// constString evaluates a string literal, a constant of the package, or a
// concatenation of them.
func constString(e ast.Expr, consts map[string]ast.Expr) (string, bool) {
	switch e := e.(type) {
	case *ast.BasicLit:
		s, err := strconv.Unquote(e.Value)
		return s, err == nil && e.Kind == token.STRING
	case *ast.Ident:
		value, ok := consts[e.Name]
		if !ok {
			return "", false
		}
		return constString(value, consts)
	case *ast.BinaryExpr:
		x, okX := constString(e.X, consts)
		y, okY := constString(e.Y, consts)
		return x + y, okX && okY && e.Op == token.ADD
	}
	return "", false
}
