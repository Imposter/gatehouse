package server

// Gatehouse as a SAML 2.0 identity provider (saml.idp, saml_service_providers): the
// metadata, single sign-on (HTTP-Redirect and HTTP-POST bindings in, HTTP-POST out),
// IdP-initiated sign-on for the service providers that allow it, and single logout.
//
// A sign-in is an interaction of kind "saml" and goes the way an authorization request
// does: sign-in, second factor, acr step-up, required actions. The service provider stands
// in for the client (a client whose ID is "saml:" and the entity ID: never a real client,
// see samlClient), and has no consent page (its administrator configured it).

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/beevik/etree"
	"github.com/crewjam/saml"
	"github.com/crewjam/saml/xmlenc"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/keys"
	"github.com/Imposter/gatehouse/internal/store"
)

const (
	samlClientPrefix = "saml:"
	kindSAML         = clientKind("saml")

	samlEntityFormat = "urn:oasis:names:tc:SAML:2.0:nameid-format:entity"
	samlBearer       = "urn:oasis:names:tc:SAML:2.0:cm:bearer"
	samlPPT          = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"
	samlUnspecified  = "urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified"
	samlInvalidNIDP  = "urn:oasis:names:tc:SAML:2.0:status:InvalidNameIDPolicy"
	samlMaxRelay     = 1024 // longer than the 80 bytes senders should keep to: some send more
)

// samlClient is the client view of a SAML service provider, for the parts of the sign-in
// shared with authorization requests (access rules, acr levels, the theme).
func (s *Server) samlClient(entityID string) (*client, error) {
	sp := s.cfg().SAMLServiceProvider(entityID)
	if sp == nil {
		return nil, errUnknownClient
	}
	return &client{ID: samlClientPrefix + sp.EntityID, Name: sp.DisplayName(), Kind: kindSAML, Access: sp.Access,
		RequireACR: sp.RequireACR, Theme: sp.Theme}, nil
}

// interactionClient is the client an interaction is for: an OAuth client, or a SAML
// service provider.
func (s *Server) interactionClient(ctx context.Context, id string) (*client, error) {
	if entityID, ok := strings.CutPrefix(id, samlClientPrefix); ok {
		return s.samlClient(entityID)
	}
	return s.resolveClient(ctx, id)
}

// samlIdP is the library's identity provider, for validating messages and making
// metadata. (Responses are made here: see samlResponse.)
func (s *Server) samlIdP() *saml.IdentityProvider {
	cfg := s.cfg()
	k := s.saml.idp
	entity, _ := url.Parse(cfg.SAML.IdP.EntityID)
	sso, _ := url.Parse(cfg.URL("/saml/sso"))
	slo, _ := url.Parse(cfg.URL("/saml/slo"))
	return &saml.IdentityProvider{
		Signer: k.Signer, Certificate: k.Cert, ExtraCertificates: k.Previous,
		MetadataURL: *entity, SSOURL: *sso, LogoutURL: *slo,
		ServiceProviderProvider: samlSPProvider{s},
		NameIDFormats:           []saml.NameIDFormat{saml.PersistentNameIDFormat, saml.EmailAddressNameIDFormat},
		LogoutBindings:          []string{saml.HTTPRedirectBinding, saml.HTTPPostBinding},
		RejectSHA1Signatures:    true,
		ReplayCache:             samlReplay{s: s, owner: cfg.SAML.IdP.EntityID},
	}
}

// samlSPProvider finds a service provider's metadata for the library.
type samlSPProvider struct{ s *Server }

func (p samlSPProvider) GetServiceProvider(r *http.Request, entityID string) (*saml.EntityDescriptor, error) {
	sp := p.s.cfg().SAMLServiceProvider(entityID)
	if sp == nil {
		return nil, os.ErrNotExist
	}
	return p.s.spMetadata(r.Context(), sp)
}

// spMetadata is what Gatehouse takes of a service provider's metadata: its assertion
// consumer services that use HTTP-POST (and are in acs_urls, when it is set), its logout
// endpoints and certificates. Without metadata, it is made from acs_urls, slo_url and
// certificate_file.
func (s *Server) spMetadata(ctx context.Context, sp *config.SAMLServiceProvider) (*saml.EntityDescriptor, error) {
	var src *saml.EntityDescriptor
	if sp.MetadataURL != "" || sp.MetadataFile != "" {
		ed, err := s.samlMetadataDoc(ctx, metadataSource{key: "sp " + sp.EntityID, url: sp.MetadataURL, file: sp.MetadataFile,
			entityID: sp.EntityID, signingPEM: sp.MetadataSigningCertificate(), refresh: sp.MetadataRefresh.D()})
		if err != nil {
			s.log.Warn("SAML service provider metadata not read", "entity", sp.EntityID, "err", err)
			return nil, err
		}
		src = ed
	} else {
		d := saml.SPSSODescriptor{SSODescriptor: saml.SSODescriptor{RoleDescriptor: saml.RoleDescriptor{
			ProtocolSupportEnumeration: "urn:oasis:names:tc:SAML:2.0:protocol"}}}
		for i, a := range sp.ACSURLs {
			d.AssertionConsumerServices = append(d.AssertionConsumerServices, saml.IndexedEndpoint{Binding: saml.HTTPPostBinding, Location: a, Index: i})
		}
		if sp.SLOURL != "" {
			d.SingleLogoutServices = []saml.Endpoint{{Binding: saml.HTTPRedirectBinding, Location: sp.SLOURL}}
		}
		if pemCert := sp.Certificate(); pemCert != "" {
			cert, err := parseCertPEM(pemCert)
			if err != nil {
				return nil, err
			}
			d.KeyDescriptors = []saml.KeyDescriptor{certKeyDescriptor("", cert)}
		}
		src = &saml.EntityDescriptor{EntityID: sp.EntityID, SPSSODescriptors: []saml.SPSSODescriptor{d}}
	}
	out := &saml.EntityDescriptor{EntityID: src.EntityID}
	for _, d := range src.SPSSODescriptors {
		var acs []saml.IndexedEndpoint
		for _, ep := range d.AssertionConsumerServices {
			if ep.Binding != saml.HTTPPostBinding || !samlEndpointOK(ep.Location) {
				continue
			}
			if len(sp.ACSURLs) > 0 && !slices.Contains(sp.ACSURLs, ep.Location) {
				continue
			}
			acs = append(acs, ep)
		}
		d.AssertionConsumerServices = acs
		if sp.WantAuthnRequestsSigned {
			yes := true
			d.AuthnRequestsSigned = &yes
		}
		out.SPSSODescriptors = append(out.SPSSODescriptors, d)
	}
	return out, nil
}

// samlEndpointOK: https, or http on a loopback address (for local development).
func samlEndpointOK(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return false
	}
	return u.Scheme == "https" || (u.Scheme == "http" && config.IsLoopbackHost(u.Hostname()))
}

func certKeyDescriptor(use string, cert *x509.Certificate) saml.KeyDescriptor {
	return saml.KeyDescriptor{Use: use, KeyInfo: saml.KeyInfo{X509Data: saml.X509Data{
		X509Certificates: []saml.X509Certificate{{Data: base64.StdEncoding.EncodeToString(cert.Raw)}}}}}
}

// spEncryptionCert is the certificate assertions to the service provider are encrypted to.
func spEncryptionCert(ed *saml.EntityDescriptor) (*x509.Certificate, error) {
	for _, d := range ed.SPSSODescriptors {
		for _, kd := range d.KeyDescriptors {
			if kd.Use != "" && kd.Use != "encryption" {
				continue
			}
			for _, c := range kd.KeyInfo.X509Data.X509Certificates {
				raw, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(c.Data), ""))
				if err != nil {
					continue
				}
				if cert, err := x509.ParseCertificate(raw); err == nil {
					return cert, nil
				}
			}
		}
	}
	return nil, errors.New("the service provider has no encryption certificate")
}

// ---- metadata -------------------------------------------------------------------------

func (s *Server) handleSAMLMetadata(w http.ResponseWriter, r *http.Request) {
	if !s.cfg().SAMLIdPEnabled() {
		http.NotFound(w, r)
		return
	}
	ed := s.samlIdP().Metadata()
	// Gatehouse decrypts nothing service providers send: it publishes no encryption key.
	d := &ed.IDPSSODescriptors[0]
	d.KeyDescriptors = slices.DeleteFunc(d.KeyDescriptors, func(k saml.KeyDescriptor) bool { return k.Use == "encryption" })
	raw, err := xml.MarshalIndent(ed, "", "  ")
	if err != nil {
		http.Error(w, "server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Write(raw)
}

// ---- single sign-on -------------------------------------------------------------------

// samlPending is a validated sign-in request, kept while the browser comes back with its
// cookies (a request received by POST), and IsPassive with it.
type samlPending struct {
	Params    store.AuthParams `json:"params"`
	IsPassive bool             `json:"is_passive,omitempty"`
}

// handleSAMLSSO receives an AuthnRequest (HTTP-Redirect: GET; HTTP-POST: POST).
func (s *Server) handleSAMLSSO(w http.ResponseWriter, r *http.Request) {
	if !s.cfg().SAMLIdPEnabled() {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxSAMLMessage)
	idp := s.samlIdP()
	req, err := saml.NewIdpAuthnRequest(idp, r)
	if err == nil {
		err = req.Validate()
	}
	issuer := ""
	if req != nil && req.Request.Issuer != nil {
		issuer = req.Request.Issuer.Value
	}
	reject := func(reason string, err error) {
		s.log.Info("SAML authentication request refused", "issuer", truncate(issuer, 256), "reason", reason, "err", err)
		s.audit(r, store.AuditEvent{Event: "saml_request_rejected", ClientID: samlClientPrefix + truncate(issuer, 256),
			Detail: map[string]any{"message": "authn_request", "reason": reason}})
		code := "invalid_request"
		if reason == "unknown_service_provider" {
			code = "invalid_client"
		}
		s.errorPage(w, r, code)
	}
	if err != nil {
		reason := "invalid"
		switch {
		case errors.Is(err, saml.ErrUnknownServiceProvider):
			reason = "unknown_service_provider"
		case errors.Is(err, saml.ErrInvalidSignature):
			reason = "signature"
		case errors.Is(err, saml.ErrExpired), errors.Is(err, saml.ErrNotYetValid):
			reason = "expired"
		case errors.Is(err, saml.ErrUnknownAssertionConsumerService):
			reason = "acs_url"
		case errors.Is(err, saml.ErrDestinationMismatch):
			reason = "destination"
		}
		reject(reason, err)
		return
	}
	sp := s.cfg().SAMLServiceProvider(issuer)
	if sp == nil || req.ACSEndpoint == nil || req.ACSEndpoint.Binding != saml.HTTPPostBinding {
		reject("acs_url", nil)
		return
	}
	if len(req.RelayState) > samlMaxRelay {
		reject("relay_state", nil)
		return
	}
	// Each request is answered once, whether signed or not (the library records signed
	// ones only).
	if ok, err := s.useSAMLID(r.Context(), jtiSAMLAuthn, sp.EntityID, req.Request.ID, req.Request.IssueInstant.Add(saml.MaxIssueDelay)); err != nil {
		s.errorPage(w, r, "server_error")
		return
	} else if !ok {
		reject("replayed", nil)
		return
	}
	p := &store.SAMLParams{EntityID: sp.EntityID, ACSURL: req.ACSEndpoint.Location, RequestID: req.Request.ID, RelayState: req.RelayState,
		ForceAuthn: req.Request.ForceAuthn != nil && *req.Request.ForceAuthn}
	ap := store.AuthParams{ClientID: samlClientPrefix + sp.EntityID, SAML: p}
	// The NameID format is the service provider's configured one; a request for another is
	// refused (saml-core §3.4.1.1).
	if pol := req.Request.NameIDPolicy; pol != nil && pol.Format != nil && *pol.Format != "" &&
		*pol.Format != string(saml.UnspecifiedNameIDFormat) && *pol.Format != nameIDFormatURN(sp) {
		s.samlStatus(w, r, sp, p, saml.StatusRequester, samlInvalidNIDP, "the NameID format is "+nameIDFormatURN(sp))
		return
	}
	// Requested authentication context: the classes that are acr levels must be reached
	// (one of them, the first that can be); other classes (PasswordProtectedTransport, ...)
	// are met by any sign-in. Only exact and minimum comparisons are offered.
	if rac := req.Request.RequestedAuthnContext; rac != nil {
		var levels []string
		for _, c := range rac.ClassRefs() {
			if s.cfg().ACRIndex(c) >= 0 {
				levels = append(levels, c)
			}
		}
		if len(levels) > 0 {
			if rac.Comparison != "" && rac.Comparison != "exact" && rac.Comparison != "minimum" {
				s.samlStatus(w, r, sp, p, saml.StatusResponder, saml.StatusNoAuthnContext, "comparison "+rac.Comparison+" is not supported")
				return
			}
			ap.ACRValues, ap.ACREssential = levels, true
		}
	}
	if p.ForceAuthn {
		ap.Prompt = "login"
	}
	pending := samlPending{Params: ap, IsPassive: req.Request.IsPassive != nil && *req.Request.IsPassive}
	if r.Method == http.MethodGet {
		s.startSAML(w, r, &pending)
		return
	}
	s.samlContinueLater(w, r, challengeSAMLSSO, "/saml/sso/continue", pending)
}

// samlContinueLater keeps v under a random token and sends the browser on to a same-site
// GET (path?s=token), which has its cookies.
func (s *Server) samlContinueLater(w http.ResponseWriter, r *http.Request, kind, path string, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		s.errorPage(w, r, "server_error")
		return
	}
	token := store.NewSecret()
	if err := s.store.PutChallenge(r.Context(), token, "", kind, data, samlStateTTL); err != nil {
		s.errorPage(w, r, "server_error")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, s.cfg().URL(path+"?"+url.Values{"s": {token}}.Encode()), http.StatusSeeOther)
}

// takeSAMLState takes what samlContinueLater kept (once).
func (s *Server) takeSAMLState(r *http.Request, kind string, v any) bool {
	token := r.URL.Query().Get("s")
	if token == "" || len(token) > 128 {
		return false
	}
	_, data, err := s.store.TakeChallenge(r.Context(), token, kind)
	return err == nil && json.Unmarshal(data, v) == nil
}

func (s *Server) handleSAMLSSOContinue(w http.ResponseWriter, r *http.Request) {
	var pending samlPending
	if !s.cfg().SAMLIdPEnabled() || !s.takeSAMLState(r, challengeSAMLSSO, &pending) || pending.Params.SAML == nil {
		s.errorPage(w, r, "expired")
		return
	}
	s.startSAML(w, r, &pending)
}

// handleSAMLIdPInitiated starts a sign-in at Gatehouse for a service provider that allows
// it (allow_idp_initiated): an unsolicited response, to its first assertion consumer
// service.
func (s *Server) handleSAMLIdPInitiated(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	sp := s.cfg().SAMLServiceProvider(q.Get("sp"))
	if sp == nil || !sp.AllowIDPInitiated {
		s.errorPage(w, r, "invalid_client")
		return
	}
	ed, err := s.spMetadata(r.Context(), sp)
	if err != nil {
		s.errorPage(w, r, "server_error")
		return
	}
	acs := ""
	for _, d := range ed.SPSSODescriptors {
		for _, ep := range d.AssertionConsumerServices {
			if acs == "" || (ep.IsDefault != nil && *ep.IsDefault) {
				acs = ep.Location
			}
		}
	}
	relay := q.Get("RelayState")
	if relay == "" {
		relay = sp.DefaultRelayState
	}
	if acs == "" || len(relay) > 80 {
		s.errorPage(w, r, "invalid_request")
		return
	}
	s.startSAML(w, r, &samlPending{Params: store.AuthParams{ClientID: samlClientPrefix + sp.EntityID,
		SAML: &store.SAMLParams{EntityID: sp.EntityID, ACSURL: acs, RelayState: relay}}})
}

// startSAML begins the sign-in for a validated request: at once with the browser's
// session, unless it has none or the request asks for a fresh sign-in.
func (s *Server) startSAML(w http.ResponseWriter, r *http.Request, pending *samlPending) {
	ctx := r.Context()
	p := pending.Params.SAML
	sp := s.cfg().SAMLServiceProvider(p.EntityID)
	if sp == nil {
		s.errorPage(w, r, "invalid_client")
		return
	}
	browser := s.browserID(w, r)
	id, ix, err := s.store.CreateInteraction(ctx, "saml", pending.Params, store.Hash(browser), s.cfg().Tokens.InteractionTTL.D())
	if err != nil {
		s.errorPage(w, r, "server_error")
		return
	}
	sess, user := s.currentSession(r)
	if sess != nil && !p.ForceAuthn {
		if err := s.store.SetInteractionUser(ctx, ix.IDHash, user.ID, sess.IDHash); err != nil {
			s.errorPage(w, r, "server_error")
			return
		}
		ix.UserID, ix.SessionHash = user.ID, sess.IDHash
		s.proceedSAML(w, r, id, ix, user, sess, pending.IsPassive)
		return
	}
	if pending.IsPassive {
		s.store.CompleteInteraction(ctx, ix.IDHash)
		s.samlStatus(w, r, sp, p, saml.StatusResponder, saml.StatusNoPassive, "")
		return
	}
	s.startLogin(w, r, id)
}

// proceedSAML runs once the user is known: policy, acr level, required actions, then the
// response. passive: the service provider asked for no interaction with the user.
func (s *Server) proceedSAML(w http.ResponseWriter, r *http.Request, interactionID string, ix *store.Interaction, u *store.User, sess *store.Session, passive bool) {
	ctx := r.Context()
	p := ix.Params.SAML
	sp := s.cfg().SAMLServiceProvider(p.EntityID)
	cl, err := s.samlClient(p.EntityID)
	if sp == nil || err != nil {
		s.store.CompleteInteraction(ctx, ix.IDHash)
		s.errorPage(w, r, "invalid_client")
		return
	}
	if sess.ImpersonatorID != "" {
		// An assertion would say the user signed in, with nothing to tell the service
		// provider otherwise: no SAML sign-ins while impersonating.
		s.store.CompleteInteraction(ctx, ix.IDHash)
		s.audit(r, store.AuditEvent{Event: "login_denied", ClientID: cl.ID, UserID: u.ID, Detail: map[string]any{"reason": "impersonating"}})
		s.errorPage(w, r, "impersonating")
		return
	}
	if !s.mayUse(cl, nil, u) {
		s.store.CompleteInteraction(ctx, ix.IDHash)
		s.audit(r, store.AuditEvent{Event: "login_denied", ClientID: cl.ID, UserID: u.ID})
		s.samlStatus(w, r, sp, p, saml.StatusResponder, saml.StatusRequestDenied, "this account may not use this application")
		return
	}
	target, essential := s.acrTarget(ctx, &ix.Params, cl, u, sess.AMR)
	if target != "" && essential && len(s.stepUpFactors(ctx, u, sess.AMR, target)) == 0 && !s.enrolmentReaches(ctx, u, sess.AMR, target) {
		s.store.CompleteInteraction(ctx, ix.IDHash)
		s.audit(r, store.AuditEvent{Event: "login_denied", ClientID: cl.ID, UserID: u.ID, Detail: map[string]any{"reason": "acr", "acr": target}})
		s.samlStatus(w, r, sp, p, saml.StatusResponder, saml.StatusNoAuthnContext, "the sign-in can't reach "+target)
		return
	}
	if passive && (target != "" || len(s.interactionActions(ctx, ix, u, sess)) > 0) {
		s.store.CompleteInteraction(ctx, ix.IDHash)
		s.samlStatus(w, r, sp, p, saml.StatusResponder, saml.StatusNoPassive, "")
		return
	}
	if !s.proceedACR(w, r, ix, cl, u, sess) {
		return
	}
	if !s.proceedActions(w, r, interactionID, ix, u, sess) {
		return
	}
	if done, err := s.store.CompleteInteraction(ctx, ix.IDHash); err != nil || !done {
		s.errorPage(w, r, "expired")
		return
	}
	ed, err := s.spMetadata(ctx, sp)
	if err != nil {
		s.errorPage(w, r, "server_error")
		return
	}
	a, err := s.samlAssertion(ctx, sp, p, u, sess)
	if err != nil {
		var nf *samlNameIDError
		if errors.As(err, &nf) {
			s.samlStatus(w, r, sp, p, saml.StatusResponder, saml.StatusRequestDenied, nf.Error())
			return
		}
		s.log.Error("SAML assertion not made", "entity", sp.EntityID, "err", err)
		s.errorPage(w, r, "server_error")
		return
	}
	raw, err := s.samlResponse(sp, ed, p, saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusSuccess}}, a)
	if err != nil {
		s.log.Error("SAML response not made", "entity", sp.EntityID, "err", err)
		s.errorPage(w, r, "server_error")
		return
	}
	// The service provider hears when the session ends (back-channel, where it can).
	if err := s.store.RecordRPSession(ctx, sess.IDHash, cl.ID, u.ID); err != nil {
		s.dbWarn("SAML session participant not recorded", err)
	}
	s.audit(r, store.AuditEvent{Event: "saml_assertion_issued", ClientID: cl.ID, UserID: u.ID, Detail: map[string]any{"idp_initiated": p.RequestID == ""}})
	s.writeSAMLPost(w, r, p.ACSURL, "SAMLResponse", raw, p.RelayState)
}

// samlStatus answers a request with a Response that carries no assertion: why it wasn't
// granted. It goes to the request's (checked) assertion consumer service.
func (s *Server) samlStatus(w http.ResponseWriter, r *http.Request, sp *config.SAMLServiceProvider, p *store.SAMLParams, code, sub, msg string) {
	ed, err := s.spMetadata(r.Context(), sp)
	if err != nil {
		s.errorPage(w, r, "server_error")
		return
	}
	st := saml.Status{StatusCode: saml.StatusCode{Value: code}}
	if sub != "" {
		st.StatusCode.StatusCode = &saml.StatusCode{Value: sub}
	}
	if msg != "" {
		st.StatusMessage = &saml.StatusMessage{Value: msg}
	}
	raw, err := s.samlResponse(sp, ed, p, st, nil)
	if err != nil {
		s.errorPage(w, r, "server_error")
		return
	}
	s.writeSAMLPost(w, r, p.ACSURL, "SAMLResponse", raw, p.RelayState)
}

// nameIDFormatURN is the NameID format of a service provider's assertions.
func nameIDFormatURN(sp *config.SAMLServiceProvider) string {
	if sp.NameIDFormat == config.NameIDEmail {
		return string(saml.EmailAddressNameIDFormat)
	}
	return string(saml.PersistentNameIDFormat)
}

type samlNameIDError struct{ msg string }

func (e *samlNameIDError) Error() string { return e.msg }

// samlNameID is the user's NameID at a service provider. The persistent one is pairwise:
// an HMAC of the user and the service provider, so service providers can't match their
// users up, and it says nothing of the account.
func (s *Server) samlNameID(sp *config.SAMLServiceProvider, userID, email string, emailVerified bool) (*saml.NameID, error) {
	idp := s.cfg().SAML.IdP.EntityID
	if sp.NameIDFormat == config.NameIDEmail {
		if email == "" || !emailVerified {
			return nil, &samlNameIDError{"the account has no verified email address"}
		}
		return &saml.NameID{Format: string(saml.EmailAddressNameIDFormat), Value: email}, nil
	}
	m := hmac.New(sha256.New, s.box.subkey("saml-nameid"))
	m.Write([]byte(s.Realm() + "\x00" + sp.EntityID + "\x00" + userID))
	return &saml.NameID{Format: string(saml.PersistentNameIDFormat), NameQualifier: idp, SPNameQualifier: sp.EntityID,
		Value: base64.RawURLEncoding.EncodeToString(m.Sum(nil))}, nil
}

// samlAssertion is the assertion of a sign-in for a service provider.
func (s *Server) samlAssertion(ctx context.Context, sp *config.SAMLServiceProvider, p *store.SAMLParams, u *store.User, sess *store.Session) (*saml.Assertion, error) {
	nid, err := s.samlNameID(sp, u.ID, u.Email, u.EmailVerified)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC().Truncate(time.Second)
	ttl := s.cfg().SAML.IdP.AssertionTTL.D()
	class := samlUnspecified
	if acr := s.acrOf(sess.AMR); acr != "" {
		class = acr
	} else if slices.Contains(strings.Fields(sess.AMR), "pwd") {
		class = samlPPT
	}
	sessEnd := time.Unix(sess.ExpiresAt, 0).UTC()
	a := &saml.Assertion{
		ID: samlID(), IssueInstant: now, Version: "2.0",
		Issuer: saml.Issuer{Format: samlEntityFormat, Value: s.cfg().SAML.IdP.EntityID},
		Subject: &saml.Subject{NameID: nid, SubjectConfirmations: []saml.SubjectConfirmation{{Method: samlBearer,
			SubjectConfirmationData: &saml.SubjectConfirmationData{NotOnOrAfter: now.Add(ttl), Recipient: p.ACSURL, InResponseTo: p.RequestID}}}},
		Conditions: &saml.Conditions{NotBefore: now.Add(-time.Minute), NotOnOrAfter: now.Add(ttl),
			AudienceRestrictions: []saml.AudienceRestriction{{Audience: saml.Audience{Value: sp.EntityID}}}},
		AuthnStatements: []saml.AuthnStatement{{AuthnInstant: time.Unix(sess.AuthTime, 0).UTC(), SessionIndex: store.SID(sess.IDHash),
			SessionNotOnOrAfter: &sessEnd, AuthnContext: saml.AuthnContext{AuthnContextClassRef: &saml.AuthnContextClassRef{Value: class}}}},
	}
	if attrs := s.samlAttributes(ctx, sp, u); len(attrs) > 0 {
		a.AttributeStatements = []saml.AttributeStatement{{Attributes: attrs}}
	}
	return a, nil
}

// samlAttributes are the attributes configured for a service provider that have a value
// for the user.
func (s *Server) samlAttributes(ctx context.Context, sp *config.SAMLServiceProvider, u *store.User) []saml.Attribute {
	var out []saml.Attribute
	var pr *principal
	principalOf := func() *principal {
		if pr == nil {
			pr = s.principalOf(ctx, u)
		}
		return pr
	}
	var org *orgClaims
	orgRead := false
	for _, a := range sp.Attributes {
		var values []string
		switch {
		case a.User != "":
			switch a.User {
			case "id":
				values = []string{u.ID}
			case "email":
				if u.EmailVerified && u.Email != "" {
					values = []string{u.Email}
				}
			case "name":
				if u.Name != "" {
					values = []string{u.Name}
				}
			case "username":
				if local, _, ok := strings.Cut(u.Email, "@"); ok && u.EmailVerified {
					values = []string{local}
				}
			}
		case a.Roles != "":
			values = s.realmRoles(principalOf())
		case a.Org != "":
			if !orgRead {
				org, orgRead = s.samlOrg(ctx, u.ID), true
			}
			if org != nil {
				switch a.Org {
				case "id":
					values = []string{org.ID}
				case "slug":
					values = []string{org.Slug}
				case "name":
					values = []string{org.Name}
				case "roles":
					values = org.Roles
				}
			}
		default:
			m := a.Mapper()
			if m == nil {
				continue
			}
			extra := s.mappedClaims(ctx, principalOf(), []*config.ClaimMapper{m}, nil, config.TokenID)
			values = samlValues(extra[m.Claim])
		}
		if len(values) == 0 {
			continue
		}
		at := saml.Attribute{Name: a.Name, FriendlyName: a.FriendlyName, NameFormat: a.NameFormat}
		for _, v := range values {
			at.Values = append(at.Values, saml.AttributeValue{Type: "xs:string", Value: v})
		}
		out = append(out, at)
	}
	return out
}

// samlOrg is the organization a SAML sign-in speaks for: the user's only one (a SAML
// request names none, and there is no page to pick one).
func (s *Server) samlOrg(ctx context.Context, userID string) *orgClaims {
	if !s.cfg().Organizations.Enabled {
		return nil
	}
	orgs, err := s.store.UserOrgs(ctx, userID)
	if err != nil || len(orgs) != 1 {
		return nil
	}
	return s.orgFor(ctx, orgs[0].Org.ID, userID)
}

// samlValues are the attribute values of a mapped claim's JSON: a string, a number or a
// boolean as text, each member of an array, an object as its JSON.
func samlValues(raw json.RawMessage) []string {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var list []json.RawMessage
	if json.Unmarshal(raw, &list) == nil {
		var out []string
		for _, v := range list {
			out = append(out, samlValues(v)...)
		}
		return out
	}
	var str string
	if json.Unmarshal(raw, &str) == nil {
		return []string{str}
	}
	return []string{string(raw)}
}

// samlResponse makes a Response: signed, and its assertion (if any) signed and encrypted,
// as the service provider is configured. Signatures go after the Issuer, where the schema
// puts them.
func (s *Server) samlResponse(sp *config.SAMLServiceProvider, ed *saml.EntityDescriptor, p *store.SAMLParams, st saml.Status, a *saml.Assertion) ([]byte, error) {
	sc, err := samlSigningContext(s.saml.idp)
	if err != nil {
		return nil, err
	}
	resp := &saml.Response{
		ID: samlID(), InResponseTo: p.RequestID, Version: "2.0", IssueInstant: time.Now().UTC().Truncate(time.Second), Destination: p.ACSURL,
		Issuer: &saml.Issuer{Format: samlEntityFormat, Value: s.cfg().SAML.IdP.EntityID},
		Status: st,
	}
	if a != nil {
		if sp.SignsAssertion() {
			sig, err := signedSignature(sc, a.Element())
			if err != nil {
				return nil, err
			}
			a.Signature = sig
		}
		if sp.EncryptAssertion {
			cert, err := spEncryptionCert(ed)
			if err != nil {
				return nil, err
			}
			plain, err := xmlBytes(a.Element())
			if err != nil {
				return nil, err
			}
			enc := xmlenc.OAEP()
			enc.BlockCipher = xmlenc.AES256GCM
			data, err := enc.Encrypt(cert, plain, nil)
			if err != nil {
				return nil, err
			}
			data.CreateAttr("Type", "http://www.w3.org/2001/04/xmlenc#Element")
			ea := etree.NewElement("saml:EncryptedAssertion")
			ea.CreateAttr("xmlns:saml", "urn:oasis:names:tc:SAML:2.0:assertion")
			ea.AddChild(data)
			resp.EncryptedAssertion = ea
		} else {
			resp.Assertion = a
		}
	}
	if a == nil || sp.SignsResponse() {
		// A status response is always signed: there is no assertion to carry a signature.
		sig, err := signedSignature(sc, resp.Element())
		if err != nil {
			return nil, err
		}
		resp.Signature = sig
	}
	return xmlBytes(resp.Element())
}

// ---- single logout --------------------------------------------------------------------

// handleSAMLSLO receives a service provider's LogoutRequest (HTTP-Redirect or HTTP-POST),
// ends the sessions it names, and answers with a LogoutResponse.
func (s *Server) handleSAMLSLO(w http.ResponseWriter, r *http.Request) {
	if !s.cfg().SAMLIdPEnabled() {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxSAMLMessage)
	ctx := r.Context()
	idp := s.samlIdP()
	req, err := saml.NewIdpLogoutRequest(idp, r)
	if err == nil {
		err = req.Validate()
	}
	if err != nil {
		issuer := ""
		if req != nil && req.Request.Issuer != nil {
			issuer = req.Request.Issuer.Value
		}
		s.log.Info("SAML logout request refused", "issuer", truncate(issuer, 256), "err", err)
		s.audit(r, store.AuditEvent{Event: "saml_request_rejected", ClientID: samlClientPrefix + truncate(issuer, 256),
			Detail: map[string]any{"message": "logout_request"}})
		s.errorPage(w, r, "invalid_request")
		return
	}
	sp := s.cfg().SAMLServiceProvider(req.Request.Issuer.Value)
	clientID := samlClientPrefix + sp.EntityID
	// The sessions the request names (by SessionIndex: the request may come without the
	// browser's cookies), or else this browser's, if it signed in to the service provider.
	// Each must be the NameID's.
	var hashes []string
	matches := func(userID string) bool {
		u, err := s.store.User(ctx, userID)
		if err != nil || req.Request.NameID == nil {
			return false
		}
		nid, err := s.samlNameID(sp, u.ID, u.Email, u.EmailVerified)
		return err == nil && hmac.Equal([]byte(nid.Value), []byte(req.Request.NameID.Value))
	}
	for _, idx := range req.Request.AllSessionIndexes() {
		hash, userID, err := s.store.RPSessionBySID(ctx, clientID, idx.Value)
		if err == nil && matches(userID) {
			hashes = append(hashes, hash)
		}
	}
	if len(req.Request.AllSessionIndexes()) == 0 {
		if sess, u := s.currentSession(r); sess != nil && matches(u.ID) {
			if _, userID, err := s.store.RPSessionBySID(ctx, clientID, store.SID(sess.IDHash)); err == nil && userID == u.ID {
				hashes = append(hashes, sess.IDHash)
			}
		}
	}
	status := saml.StatusSuccess
	cur := ""
	if c := s.cookieValue(r, cookieSession); c != "" {
		cur = store.Hash(c)
	}
	for _, h := range hashes {
		// It asked, so it isn't told again; the session's other participants are.
		if err := s.store.ForgetRPSession(ctx, h, clientID); err != nil {
			s.dbWarn("SAML session participant not forgotten", err)
		}
		sess, _ := s.store.SessionByHash(ctx, h)
		if _, err := s.store.RevokeSession(ctx, h, ""); err != nil {
			status = saml.StatusResponder
			continue
		}
		if sess != nil {
			s.audit(r, store.AuditEvent{Event: "logout", ClientID: clientID, UserID: sess.UserID})
		}
		if h == cur {
			s.clearCookie(w, cookieSession)
		}
	}
	s.deliveries.poke()
	resp := req.MakeLogoutResponse(status)
	if req.SLOEndpoint.Binding == saml.HTTPRedirectBinding {
		if err := req.WriteLogoutResponse(w, resp); err != nil {
			s.errorPage(w, r, "server_error")
		}
		return
	}
	sc, err := samlSigningContext(s.saml.idp)
	if err == nil {
		resp.Signature, err = signedSignature(sc, resp.Element())
	}
	var raw []byte
	if err == nil {
		raw, err = xmlBytes(resp.Element())
	}
	if err != nil {
		s.errorPage(w, r, "server_error")
		return
	}
	s.writeSAMLPost(w, r, resp.Destination, "SAMLResponse", raw, req.RelayState)
}

// samlLogoutDelivery is the back-channel logout of a session (or of a user, without sid)
// at a service provider: a signed LogoutRequest over SOAP, to the SOAP single logout
// endpoint of its metadata. nil without one: front-channel logout isn't sent (see
// docs/saml.md).
func (s *Server) samlLogoutDelivery(ctx context.Context, d *store.Delivery) (*http.Request, error) {
	sp := s.cfg().SAMLServiceProvider(strings.TrimPrefix(d.ClientID, samlClientPrefix))
	if sp == nil {
		return nil, nil
	}
	ed, err := s.spMetadata(ctx, sp)
	if err != nil {
		return nil, err
	}
	loc := ""
	for _, sd := range ed.SPSSODescriptors {
		for _, ep := range sd.SingleLogoutServices {
			if ep.Binding == saml.SOAPBinding && loc == "" && samlEndpointOK(ep.Location) {
				loc = ep.Location
			}
		}
	}
	if loc == "" {
		return nil, nil
	}
	email, verified := "", false
	if sp.NameIDFormat == config.NameIDEmail {
		u, err := s.store.User(ctx, d.Subject)
		if err != nil {
			return nil, nil // the user is gone, and their address with them
		}
		email, verified = u.Email, u.EmailVerified
	}
	nid, err := s.samlNameID(sp, d.Subject, email, verified)
	if err != nil {
		return nil, nil
	}
	now := time.Now().UTC().Truncate(time.Second)
	until := now.Add(logoutTokenTTL)
	lr := &saml.LogoutRequest{ID: samlID(), Version: "2.0", IssueInstant: now, NotOnOrAfter: &until, Destination: loc,
		Issuer: &saml.Issuer{Format: samlEntityFormat, Value: s.cfg().SAML.IdP.EntityID}, NameID: nid}
	if d.SID != "" {
		lr.SessionIndex = &saml.SessionIndex{Value: d.SID}
	}
	sc, err := samlSigningContext(s.saml.idp)
	if err != nil {
		return nil, err
	}
	if lr.Signature, err = signedSignature(sc, lr.Element()); err != nil {
		return nil, err
	}
	env := etree.NewElement("soap:Envelope")
	env.CreateAttr("xmlns:soap", "http://schemas.xmlsoap.org/soap/envelope/")
	env.CreateElement("soap:Body").AddChild(lr.Element())
	body, err := xmlBytes(env)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, loc, strings.NewReader(string(body)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "text/xml; charset=utf-8")
	req.Header.Set("SOAPAction", "http://www.oasis-open.org/committees/security")
	return req, nil
}

// parseCertPEM reads a PEM certificate.
func parseCertPEM(pemCert string) (*x509.Certificate, error) {
	cert, err := keys.ParseCertificatePEM([]byte(pemCert))
	if err != nil {
		return nil, fmt.Errorf("certificate: %w", err)
	}
	return cert, nil
}

// SAMLServiceProviderInfo is a service provider as the admin console shows it.
type SAMLServiceProviderInfo struct {
	EntityID                string   `json:"entity_id"`
	Name                    string   `json:"name,omitempty"`
	ACSURLs                 []string `json:"acs_urls"`
	Metadata                string   `json:"metadata"`
	NameIDFormat            string   `json:"name_id_format"`
	SignAssertion           bool     `json:"sign_assertion"`
	SignResponse            bool     `json:"sign_response"`
	EncryptAssertion        bool     `json:"encrypt_assertion"`
	WantAuthnRequestsSigned bool     `json:"want_authn_requests_signed"`
	AllowIDPInitiated       bool     `json:"allow_idp_initiated"`
	Attributes              []string `json:"attributes"`
}

// adminSAML lists the realm's SAML identity provider and service providers (read-only:
// they are configured in the YAML).
func (s *Server) adminSAML(w http.ResponseWriter, r *http.Request) {
	c := s.cfg()
	out := struct {
		Enabled          bool                       `json:"enabled"`
		EntityID         string                     `json:"entity_id,omitempty"`
		MetadataURL      string                     `json:"metadata_url,omitempty"`
		ServiceProviders []*SAMLServiceProviderInfo `json:"service_providers"`
	}{ServiceProviders: []*SAMLServiceProviderInfo{}}
	if c.SAMLIdPEnabled() {
		out.Enabled = true
		out.EntityID = c.SAML.IdP.EntityID
		out.MetadataURL = c.URL("/saml/metadata")
		for _, sp := range c.SAMLServiceProviders {
			info := &SAMLServiceProviderInfo{
				EntityID: sp.EntityID, Name: sp.Name, ACSURLs: sp.ACSURLs, NameIDFormat: sp.NameIDFormat,
				SignAssertion: sp.SignsAssertion(), SignResponse: sp.SignsResponse(), EncryptAssertion: sp.EncryptAssertion,
				WantAuthnRequestsSigned: sp.WantAuthnRequestsSigned, AllowIDPInitiated: sp.AllowIDPInitiated,
				Metadata: "config",
			}
			switch {
			case sp.MetadataURL != "":
				info.Metadata = sp.MetadataURL
			case sp.MetadataFile != "":
				info.Metadata = "file"
			}
			if info.ACSURLs == nil {
				info.ACSURLs = []string{}
			}
			attrs := sp.Attributes
			if len(attrs) == 0 {
				attrs = config.DefaultSAMLAttributes
			}
			for _, a := range attrs {
				name := a.Name
				if a.FriendlyName != "" {
					name = a.FriendlyName
				}
				info.Attributes = append(info.Attributes, name)
			}
			out.ServiceProviders = append(out.ServiceProviders, info)
		}
	}
	writeJSON(w, http.StatusOK, out)
}
