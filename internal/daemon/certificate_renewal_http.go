// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	commonv1 "github.com/Work-Fort/Proto/gen/go/workfort/common/v1"
	"github.com/Work-Fort/Proto/wire"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// registerCertificateRenewal adds the API for the certificate renewal
// descriptor. Everyone signed in reads it in GET /api/services. The role
// certificate_renewal can keep it current, but only operators remove it.
func (a *Admin) registerCertificateRenewal(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/admin/certificate-renewal", a.require(domain.RoleCertificateRenewal, a.getCertificateRenewal))
	mux.HandleFunc("PUT /api/admin/certificate-renewal", a.require(domain.RoleCertificateRenewal, a.putCertificateRenewal))
	mux.HandleFunc("DELETE /api/admin/certificate-renewal", a.require(domain.RoleOperator, a.deleteCertificateRenewal))
}

func (a *Admin) getCertificateRenewal(w http.ResponseWriter, r *http.Request) {
	descriptor, err := a.store.GetCertificateRenewal(r.Context())
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeRawJSON(w, http.StatusOK, descriptor)
}

func (a *Admin) putCertificateRenewal(w http.ResponseWriter, r *http.Request) {
	var in commonv1.CertificateRenewalDescriptor
	if !readAdminProto(w, r, &in) {
		return
	}
	if err := normalizeCertificateRenewal(&in); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	descriptor, err := wire.Marshal(&in)
	if err == nil {
		err = a.store.PutCertificateRenewal(r.Context(), descriptor)
	}
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeRawJSON(w, http.StatusOK, descriptor)
}

func (a *Admin) deleteCertificateRenewal(w http.ResponseWriter, r *http.Request) {
	if err := a.store.DeleteCertificateRenewal(r.Context()); err != nil {
		writeStoreError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// pivSlot matches the PIV slots that hold a signing key: 9a, 9c, 9d, 9e, and the
// retired ones 82 to 95.
var pivSlot = regexp.MustCompile(`^(8[2-9a-f]|9[0-5acde])$`)

// normalizeCertificateRenewal trims the text in d, and reports why d isn't
// valid. The error never repeats a value. Clients check more, such as the chains
// of the certificates, because Pylon is no trust anchor.
func normalizeCertificateRenewal(d *commonv1.CertificateRenewalDescriptor) error {
	for _, f := range []struct {
		name  string
		value *string
	}{
		{"fort", &d.Fort}, {"api", &d.Api}, {"issuer", &d.Issuer}, {"identity_issuer", &d.IdentityIssuer},
		{"client_id", &d.ClientId}, {"redirect_uri", &d.RedirectUri}, {"audience", &d.Audience},
	} {
		if err := trimRequired(f.name, f.value); err != nil {
			return err
		}
	}
	if err := checkURLWithHost("api", d.Api); err != nil {
		return err
	}
	if err := checkURLWithHost("identity_issuer", d.IdentityIssuer); err != nil {
		return err
	}
	if err := checkLoopbackRedirect(d.RedirectUri); err != nil {
		return err
	}
	if d.Audience == d.ClientId {
		return errors.New("audience must differ from client_id")
	}

	if len(d.Scopes) == 0 {
		return errors.New("scopes must have at least one scope")
	}
	for i := range d.Scopes {
		name := fmt.Sprintf("scopes[%d]", i)
		if err := trimRequired(name, &d.Scopes[i]); err != nil {
			return err
		}
		// A list in one string would hide the scopes refused below.
		if len(strings.Fields(d.Scopes[i])) > 1 {
			return fmt.Errorf("%s must be a single scope", name)
		}
		if d.Scopes[i] == "openid" || d.Scopes[i] == "offline_access" {
			return fmt.Errorf("%s must not be openid or offline_access", name)
		}
	}

	if len(d.SigningKeys) == 0 {
		return errors.New("signing_keys must have at least one key")
	}
	keyIDs := map[string]bool{}
	for i, k := range d.SigningKeys {
		name := fmt.Sprintf("signing_keys[%d]", i)
		if err := trimRequired(name+".key_id", &k.KeyId); err != nil {
			return err
		}
		if keyIDs[k.KeyId] {
			return fmt.Errorf("%s.key_id is used twice", name)
		}
		keyIDs[k.KeyId] = true
		if err := trimRequired(name+".label", &k.Label); err != nil {
			return err
		}
		if k.Serial == 0 {
			return fmt.Errorf("%s.serial must be greater than 0", name)
		}
		if k.Slot = strings.ToLower(strings.TrimSpace(k.Slot)); !pivSlot.MatchString(k.Slot) {
			return fmt.Errorf("%s.slot must be a PIV slot in hex: 9a, 9c, 9d, 9e or 82 to 95", name)
		}
		if _, err := x509.ParseCertificate(k.IssuerCertDer); err != nil {
			return fmt.Errorf("%s.issuer_cert_der must be an X.509 certificate in DER", name)
		}
	}

	if len(d.Profiles) == 0 {
		return errors.New("profiles must have at least one profile")
	}
	profiles := map[string]bool{}
	for i, p := range d.Profiles {
		name := fmt.Sprintf("profiles[%d]", i)
		if err := trimRequired(name+".name", &p.Name); err != nil {
			return err
		}
		if profiles[p.Name] {
			return fmt.Errorf("%s.name is used twice", name)
		}
		profiles[p.Name] = true
		if cert, err := x509.ParseCertificate(p.CurrentCertDer); err != nil || !cert.IsCA {
			return fmt.Errorf("%s.current_cert_der must be an X.509 CA certificate in DER", name)
		}
		if p.MaxValiditySecs != nil && *p.MaxValiditySecs <= 0 {
			return fmt.Errorf("%s.max_validity_secs must be greater than 0", name)
		}
	}
	return nil
}

// trimRequired trims value, and reports if nothing is left.
func trimRequired(name string, value *string) error {
	if *value = strings.TrimSpace(*value); *value == "" {
		return fmt.Errorf("%s is required", name)
	}
	return nil
}

// checkURLWithHost is domain.CheckHTTPURL that also refuses a port without a host.
func checkURLWithHost(name, value string) error {
	if err := domain.CheckHTTPURL(name, value); err != nil {
		return err
	}
	if u, err := url.Parse(value); err != nil || u.Hostname() == "" {
		return fmt.Errorf("%s must have a host", name)
	}
	return nil
}

func checkLoopbackRedirect(value string) error {
	u, err := url.Parse(value)
	if err == nil && u.Scheme == "http" && u.User == nil {
		switch u.Hostname() {
		case "127.0.0.1", "::1", "localhost":
			return nil
		}
	}
	return errors.New("redirect_uri must be an http URL on 127.0.0.1, [::1] or localhost, without credentials")
}
