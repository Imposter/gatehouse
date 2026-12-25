package server

// Gatehouse as a SAML 2.0 service provider: an upstream of type saml signs people in at an
// external SAML identity provider. The browser goes there with an AuthnRequest
// (HTTP-Redirect, signed by default) and comes back to <issuer>/saml/acs/<upstream> with a
// Response (HTTP-POST). The library checks the signatures, the destination, the
// InResponseTo (our request, which belongs to the interaction, which belongs to the
// browser), the issuer, the audience, the time windows and the bearer confirmation;
// Gatehouse adds which of the response and the assertion must be signed, one assertion
// only, no transient subjects, no DOCTYPE, and that each assertion is used once.

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/beevik/etree"
	"github.com/crewjam/saml"
	dsig "github.com/russellhaering/goxmldsig"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/mail"
	"github.com/Imposter/gatehouse/internal/store"
)

// samlServiceProvider is the library's service provider for a SAML upstream, with the
// identity provider's metadata.
func (s *Server) samlServiceProvider(ctx context.Context, up *config.Upstream) (*saml.ServiceProvider, error) {
	c := up.SAML
	ed, err := s.samlMetadataDoc(ctx, metadataSource{key: "idp " + up.ID, url: c.MetadataURL, file: c.MetadataFile,
		entityID: c.IdPEntityID, signingPEM: c.MetadataSigningCertificate(), refresh: c.MetadataRefresh.D()})
	if err != nil {
		return nil, err
	}
	if len(ed.IDPSSODescriptors) == 0 {
		return nil, errors.New("the metadata describes no identity provider")
	}
	k := s.saml.sp[up.ID]
	acs, _ := url.Parse(s.cfg().URL("/saml/acs/" + up.ID))
	meta, _ := url.Parse(s.cfg().URL("/saml/sp/" + up.ID))
	sp := &saml.ServiceProvider{
		EntityID: s.cfg().SAMLEntityID(up), Key: k.Signer, Certificate: k.Cert, EncryptionKey: k.RSA(), DecryptionKeys: k.PreviousKeys,
		MetadataURL: *meta, AcsURL: *acs, IDPMetadata: ed,
		AuthnNameIDFormat:    saml.PersistentNameIDFormat,
		RejectSHA1Signatures: true,
	}
	if c.Subject != "" {
		sp.AuthnNameIDFormat = saml.UnspecifiedNameIDFormat
	}
	if c.SignsRequests() {
		sp.SignatureMethod = dsig.RSASHA256SignatureMethod
	}
	return sp, nil
}

// samlUpstreamLogin sends the browser to the identity provider with an AuthnRequest.
func (s *Server) samlUpstreamLogin(w http.ResponseWriter, r *http.Request, ix *store.Interaction, up *config.Upstream) {
	sp, err := s.samlServiceProvider(r.Context(), up)
	if err != nil {
		s.log.Error("SAML upstream unavailable", "upstream", up.ID, "err", err)
		s.errorPage(w, r, "upstream_unavailable")
		return
	}
	sso := sp.GetSSOBindingLocation(saml.HTTPRedirectBinding)
	if sso == "" || !samlEndpointOK(sso) {
		s.log.Error("SAML upstream has no usable HTTP-Redirect sign-on endpoint", "upstream", up.ID)
		s.errorPage(w, r, "upstream_unavailable")
		return
	}
	if hasPrompt(&ix.Params, "login") || (ix.Kind == "authorize" && ix.Params.MaxAge != nil) {
		yes := true
		sp.ForceAuthn = &yes // a fresh sign-in asked of Gatehouse is asked of the provider too
	}
	req, err := sp.MakeAuthenticationRequest(sso, saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	if err != nil {
		s.errorPage(w, r, "server_error")
		return
	}
	// RelayState finds the interaction again; the request's ID is what the response must
	// answer.
	state := store.NewSecret()
	if err := s.store.SetInteractionUpstream(r.Context(), ix.IDHash, up.ID, state, req.ID, ""); err != nil {
		s.errorPage(w, r, "server_error")
		return
	}
	u, err := req.Redirect(state, sp)
	if err != nil {
		s.errorPage(w, r, "server_error")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, u.String(), http.StatusSeeOther)
}

// handleSAMLSPMetadata publishes Gatehouse's service provider metadata for a SAML
// upstream, at its entity ID.
func (s *Server) handleSAMLSPMetadata(w http.ResponseWriter, r *http.Request) {
	up := s.cfg().Upstream(r.PathValue("upstream"))
	if up == nil || !up.IsSAML() {
		http.NotFound(w, r)
		return
	}
	k := s.saml.sp[up.ID]
	acs, _ := url.Parse(s.cfg().URL("/saml/acs/" + up.ID))
	meta, _ := url.Parse(s.cfg().URL("/saml/sp/" + up.ID))
	sp := &saml.ServiceProvider{EntityID: s.cfg().SAMLEntityID(up), Key: k.Signer, Certificate: k.Cert, MetadataURL: *meta, AcsURL: *acs,
		AuthnNameIDFormat: saml.PersistentNameIDFormat}
	if up.SAML.SignsRequests() {
		sp.SignatureMethod = dsig.RSASHA256SignatureMethod
	}
	raw, err := xml.MarshalIndent(sp.Metadata(), "", "  ")
	if err != nil {
		http.Error(w, "server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Write(raw)
}

// samlSignedIn is a verified sign-in at a SAML upstream, waiting for the browser to come
// back with its cookies.
type samlSignedIn struct {
	Interaction string         `json:"interaction"` // the interaction's ID hash
	Profile     *store.Profile `json:"profile"`
	// Fresh: the identity provider says it signed the person in just now.
	Fresh bool `json:"fresh,omitempty"`
}

// signedElements records which elements of a response the library verified a signature
// of: "Response", "Assertion", or both.
type signedElements struct {
	seen map[string]bool
}

func (v *signedElements) VerifySignature(vc *dsig.ValidationContext, el *etree.Element) error {
	_, err := v.VerifySignedElement(vc, el)
	return err
}

func (v *signedElements) VerifySignedElement(vc *dsig.ValidationContext, el *etree.Element) (*etree.Element, error) {
	signed, err := vc.Validate(el)
	if err != nil {
		// Without the certificate in KeyInfo, dsig only picks a single trusted one: try each
		// (as the library does without a verifier of its own).
		cs, ok := vc.CertificateStore.(*dsig.MemoryX509CertificateStore)
		if !ok || len(cs.Roots) < 2 {
			return nil, err
		}
		for _, cert := range cs.Roots {
			one := *vc
			one.CertificateStore = &dsig.MemoryX509CertificateStore{Roots: []*x509.Certificate{cert}}
			if signed, err = one.Validate(el.Copy()); err == nil {
				break
			}
		}
		if err != nil {
			return nil, err
		}
	}
	v.seen[el.Tag] = true
	return signed, nil
}

// handleSAMLACS receives the identity provider's Response.
func (s *Server) handleSAMLACS(w http.ResponseWriter, r *http.Request) {
	up := s.cfg().Upstream(r.PathValue("upstream"))
	if up == nil || !up.IsSAML() {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxSAMLMessage)
	if err := r.ParseForm(); err != nil {
		s.errorPage(w, r, "login_failed")
		return
	}
	ctx := r.Context()
	// The interaction, by the RelayState we sent: no RelayState (an unsolicited response),
	// no sign-in.
	ix, err := s.store.InteractionByUpstreamState(ctx, r.PostForm.Get("RelayState"))
	if err != nil || ix.UpstreamID != up.ID || ix.UpstreamNonce == "" {
		s.samlRejected(r, up, "no_request", nil)
		s.errorPage(w, r, "expired")
		return
	}
	raw, err := base64.StdEncoding.DecodeString(r.PostForm.Get("SAMLResponse"))
	if err != nil {
		s.samlRejected(r, up, "malformed", err)
		s.errorPage(w, r, "login_failed")
		return
	}
	profile, fresh, reason, err := s.samlProfile(ctx, up, raw, ix.UpstreamNonce)
	if err != nil {
		s.samlRejected(r, up, reason, err)
		s.errorPage(w, r, "login_failed")
		return
	}
	s.continueLater(w, r, challengeSAMLACS, "/saml/acs/"+up.ID+"/continue", samlSignedIn{Interaction: ix.IDHash, Profile: profile, Fresh: fresh})
}

func (s *Server) samlRejected(r *http.Request, up *config.Upstream, reason string, err error) {
	s.log.Warn("SAML response refused", "upstream", up.ID, "reason", reason, "err", samlPrivateErr(err))
	s.audit(r, store.AuditEvent{Event: "saml_response_rejected", Detail: map[string]any{"upstream": up.ID, "reason": reason}})
}

// samlPrivateErr is the reason the library keeps out of its error message.
func samlPrivateErr(err error) error {
	var ire *saml.InvalidResponseError
	if errors.As(err, &ire) && ire.PrivateErr != nil {
		return ire.PrivateErr
	}
	return err
}

// samlProfile checks a Response and returns who signed in, whether the identity provider
// signed them in just now, and on failure a short reason for the audit log.
func (s *Server) samlProfile(ctx context.Context, up *config.Upstream, raw []byte, requestID string) (*store.Profile, bool, string, error) {
	if bytes.Contains(raw, []byte("<!DOCTYPE")) || bytes.Contains(raw, []byte("<!ENTITY")) {
		return nil, false, "doctype", errors.New("a document type declaration")
	}
	// Exactly one assertion (in the clear or encrypted), anywhere in the document.
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(raw); err != nil || doc.Root() == nil {
		return nil, false, "malformed", err
	}
	n := len(doc.FindElements("//Assertion")) + len(doc.FindElements("//EncryptedAssertion"))
	if n != 1 {
		return nil, false, "assertions", errors.New("not exactly one assertion")
	}
	sp, err := s.samlServiceProvider(ctx, up)
	if err != nil {
		return nil, false, "metadata", err
	}
	rec := &signedElements{seen: map[string]bool{}}
	sp.SignatureVerifier = rec
	a, err := sp.ParseXMLResponse(raw, []string{requestID}, sp.AcsURL)
	if err != nil {
		reason := "invalid"
		switch pe := samlPrivateErr(err); {
		case errors.Is(pe, saml.ErrInvalidSignature):
			reason = "signature"
		case errors.Is(pe, saml.ErrExpired), errors.Is(pe, saml.ErrNotYetValid):
			reason = "expired"
		case errors.Is(pe, saml.ErrDestinationMismatch):
			reason = "destination"
		}
		return nil, false, reason, err
	}
	switch need := up.SAML.RequireSigned; {
	case (need == "response" || need == "both") && !rec.seen["Response"]:
		return nil, false, "signature", errors.New("the response is not signed")
	case (need == "assertion" || need == "both") && !rec.seen["Assertion"]:
		return nil, false, "signature", errors.New("the assertion is not signed")
	}
	// Each assertion is used once (until it would expire anyway), on every instance.
	until := time.Now().Add(10 * time.Minute)
	if a.Conditions != nil && !a.Conditions.NotOnOrAfter.IsZero() {
		until = a.Conditions.NotOnOrAfter
	}
	if ok, err := s.useSAMLID(ctx, jtiSAMLAssertion, sp.IDPMetadata.EntityID, a.ID, until); err != nil {
		return nil, false, "server_error", err
	} else if !ok {
		return nil, false, "replayed", errors.New("assertion " + a.ID + " was used before")
	}
	attrs := samlAttrValues(a)
	c := up.SAML
	var subject string
	if c.Subject != "" {
		if v := attrs[c.Subject]; len(v) == 1 {
			subject = v[0]
		}
	} else if a.Subject != nil && a.Subject.NameID != nil {
		switch a.Subject.NameID.Format {
		case string(saml.PersistentNameIDFormat), "", string(saml.UnspecifiedNameIDFormat):
			subject = a.Subject.NameID.Value
		default:
			// A transient NameID is new at every sign-in, and an email can change hands:
			// neither identifies an account. (Set saml.subject to an attribute instead.)
			return nil, false, "subject", errors.New("the NameID format " + a.Subject.NameID.Format + " can't identify an account")
		}
	}
	subject = strings.TrimSpace(subject)
	if subject == "" || len(subject) > 256 {
		return nil, false, "subject", errors.New("no subject")
	}
	p := &store.Profile{Upstream: up.ID, Subject: subject}
	if c.Email != "" && c.TrustEmail {
		if v := attrs[c.Email]; len(v) > 0 && mail.ValidAddress(strings.ToLower(v[0])) {
			p.Email, p.EmailVerified = strings.ToLower(v[0]), true
		}
	}
	if c.Name != "" {
		if v := attrs[c.Name]; len(v) > 0 {
			p.Name = truncate(v[0], 256)
		}
	}
	if keep := s.cfg().KeptUpstreamClaims(); len(keep) > 0 {
		// The assertion's attributes as claims (each a string, or a list when it has several
		// values), and the groups attribute as "groups": what claim mappers can read.
		claims := map[string]any{}
		for name, v := range attrs {
			if len(v) == 1 {
				claims[name] = v[0]
			} else {
				claims[name] = v
			}
		}
		if c.Groups != "" {
			claims["groups"] = attrs[c.Groups]
		}
		if raw, err := json.Marshal(claims); err == nil {
			p.Claims = store.KeepClaims(raw, keep)
		}
	}
	fresh := false
	for _, st := range a.AuthnStatements {
		if time.Since(st.AuthnInstant) < freshSignIn {
			fresh = true
		}
	}
	return p, fresh, "", nil
}

// samlAttrValues are an assertion's attribute values by attribute name (and friendly
// name): the set of names is the identity provider's, so this is a map.
func samlAttrValues(a *saml.Assertion) map[string][]string {
	out := map[string][]string{}
	for _, st := range a.AttributeStatements {
		for _, at := range st.Attributes {
			var vs []string
			for _, v := range at.Values {
				vs = append(vs, v.Value)
			}
			out[at.Name] = append(out[at.Name], vs...)
			if at.FriendlyName != "" && at.FriendlyName != at.Name {
				out[at.FriendlyName] = append(out[at.FriendlyName], vs...)
			}
		}
	}
	return out
}

// handleSAMLACSContinue finishes the sign-in in the browser that started it.
func (s *Server) handleSAMLACSContinue(w http.ResponseWriter, r *http.Request) {
	up := s.cfg().Upstream(r.PathValue("upstream"))
	var in samlSignedIn
	if up == nil || !up.IsSAML() || !s.takeContinued(r, challengeSAMLACS, &in) || in.Profile == nil || in.Profile.Upstream != up.ID {
		s.errorPage(w, r, "expired")
		return
	}
	ix, err := s.store.PendingInteractionByHash(r.Context(), in.Interaction)
	if err != nil || ix.UpstreamID != up.ID {
		s.errorPage(w, r, "expired")
		return
	}
	if ix.BrowserHash != store.Hash(s.cookieValue(r, cookieBrowser)) {
		s.errorPage(w, r, "wrong_browser")
		return
	}
	if ix.Params.ConfirmEmail != "" && !(in.Fresh && hasPrompt(&ix.Params, "login")) {
		// Not a fresh sign-in at the provider: it confirms no email link (see upstreamAnswered).
		ix.Params.ConfirmEmail = ""
	}
	cl, _ := s.interactionClient(r.Context(), ix.Params.ClientID)
	s.upstreamSignedIn(w, r, ix, cl, up.ID, in.Profile)
}
