package server

// SAML 2.0, both ways: Gatehouse as the identity provider of SAML service providers
// (saml_idp.go), and as a service provider signing people in at an external SAML identity
// provider, an upstream of type saml (saml_sp.go).
//
// XML signatures, encryption and the SAML protocol rules are github.com/crewjam/saml's,
// with github.com/russellhaering/goxmldsig and github.com/beevik/etree under it: none of it
// is hand-written here. That library reads a signed message only from what its signature
// covers (no signature wrapping), parses untrusted XML only after a round-trip check (no
// entity expansion, no ambiguous namespaces), takes a Response's assertions only from the
// signed element, and checks destinations, audiences, time windows, bearer confirmations
// and InResponseTo. Gatehouse adds what is policy: which entities it trusts, exact
// endpoint lists, replay records shared by every instance (the jtis table), binding to the
// browser, and which of a response or assertion must be signed.

import (
	"bytes"
	"context"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/beevik/etree"
	"github.com/crewjam/saml"
	"github.com/crewjam/saml/samlsp"
	dsig "github.com/russellhaering/goxmldsig"

	"github.com/Imposter/gatehouse/internal/cimd"
	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/keys"
	"github.com/Imposter/gatehouse/internal/store"
)

// maxSAMLMetadata bounds a metadata document; maxSAMLMessage a posted SAML message.
const (
	maxSAMLMetadata = 1 << 20
	maxSAMLMessage  = 256 << 10
	// samlStateTTL is how long a message received by POST waits for the browser to come
	// back with its cookies (see the continue endpoints).
	samlStateTTL = 5 * time.Minute
)

// samlState is the realm's SAML keys and the metadata documents it has read.
type samlState struct {
	idp *keys.CertKey            // the identity provider's signing key, when enabled
	sp  map[string]*keys.CertKey // each SAML upstream's service provider key
	mu  sync.Mutex
	doc map[string]*samlMetadata
	// http fetches metadata: through the address guard unless a test replaces it.
	http *http.Client
}

type samlMetadata struct {
	ed      *saml.EntityDescriptor
	fetched time.Time
}

// initSAML loads (or generates) the realm's SAML keys.
func (s *Server) initSAML(cfg *config.Config, rt http.RoundTripper) error {
	st := &samlState{sp: map[string]*keys.CertKey{}, doc: map[string]*samlMetadata{}}
	if rt == nil {
		rt = cimd.GuardedTransport(10 * time.Second)
	}
	st.http = &http.Client{Timeout: 15 * time.Second, Transport: rt, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" && !config.IsLoopbackHost(req.URL.Hostname()) {
			return errors.New("redirected away from https")
		}
		if len(via) >= 3 {
			return errors.New("too many redirects")
		}
		return nil
	}}
	if cfg.SAMLIdPEnabled() {
		idp := cfg.SAML.IdP
		k, err := keys.LoadCertKey(idp.KeyFile, idp.CertificateFile, idp.KeyType, "Gatehouse SAML IdP "+idp.EntityID, true)
		if err != nil {
			return fmt.Errorf("saml.idp key: %w", err)
		}
		if k.Previous, err = keys.LoadCertificates(idp.PreviousCertificates); err != nil {
			return fmt.Errorf("saml.idp.previous_certificates: %w", err)
		}
		st.idp = k
	}
	for _, up := range cfg.Upstreams {
		if !up.IsSAML() {
			continue
		}
		keyFile, certFile, generate := up.SAML.KeyFile, up.SAML.CertificateFile, false
		if keyFile == "" {
			// One generated key for every SAML upstream of the realm.
			keyFile, certFile, generate = cfg.Signing.KeysDir+"/saml-sp.key", cfg.Signing.KeysDir+"/saml-sp.crt", true
		}
		k, err := keys.LoadCertKey(keyFile, certFile, "rsa", "Gatehouse SAML SP "+cfg.Issuer, generate)
		if err != nil {
			return fmt.Errorf("upstream %s: saml key: %w", up.ID, err)
		}
		if k.RSA() == nil {
			return fmt.Errorf("upstream %s: the saml key must be RSA (it decrypts assertions)", up.ID)
		}
		if k.PreviousKeys, err = keys.LoadRSAKeys(up.SAML.PreviousKeyFiles); err != nil {
			return fmt.Errorf("upstream %s: saml.previous_key_files: %w", up.ID, err)
		}
		st.sp[up.ID] = k
	}
	s.saml = st
	return nil
}

// metadataSource is where an entity's metadata comes from.
type metadataSource struct {
	key        string // cache key
	url, file  string
	entityID   string // the entity to pick ("" for an upstream: its only identity provider)
	signingPEM string // the certificate the document must be signed with, or ""
	refresh    time.Duration
}

// samlMetadataDoc reads an entity's metadata, from the cache while it is fresh. A URL that
// can't be fetched again leaves the last good copy in use (and is tried again in a minute).
func (s *Server) samlMetadataDoc(ctx context.Context, src metadataSource) (*saml.EntityDescriptor, error) {
	st := s.saml
	st.mu.Lock()
	defer st.mu.Unlock()
	cached := st.doc[src.key]
	if cached != nil && (src.url == "" || time.Since(cached.fetched) < src.refresh) {
		return cached.ed, nil
	}
	ed, err := s.loadMetadata(ctx, src)
	if err != nil {
		if cached != nil {
			s.log.Warn("SAML metadata not refreshed; the last copy stays in use", "entity", src.key, "err", err)
			cached.fetched = time.Now().Add(-src.refresh + time.Minute)
			return cached.ed, nil
		}
		return nil, err
	}
	st.doc[src.key] = &samlMetadata{ed: ed, fetched: time.Now()}
	return ed, nil
}

func (s *Server) loadMetadata(ctx context.Context, src metadataSource) (*saml.EntityDescriptor, error) {
	var raw []byte
	var err error
	if src.file != "" {
		raw, err = readLimited(func() (io.ReadCloser, error) { return os.Open(src.file) })
	} else {
		raw, err = readLimited(func() (io.ReadCloser, error) {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, src.url, nil)
			if err != nil {
				return nil, err
			}
			req.Header.Set("Accept", "application/samlmetadata+xml, application/xml, text/xml")
			req.Header.Set("User-Agent", "Gatehouse")
			res, err := s.saml.http.Do(req)
			if err != nil {
				return nil, err
			}
			if res.StatusCode != http.StatusOK {
				res.Body.Close()
				return nil, fmt.Errorf("status %d", res.StatusCode)
			}
			return res.Body, nil
		})
	}
	if err != nil {
		return nil, err
	}
	var ed *saml.EntityDescriptor
	if src.signingPEM != "" {
		cert, cerr := keys.ParseCertificatePEM([]byte(src.signingPEM))
		if cerr != nil {
			return nil, cerr
		}
		certs := []*x509.Certificate{cert}
		if src.entityID != "" {
			ed, err = samlsp.ParseSignedMetadataByEntityID(raw, src.entityID, certs)
		} else {
			ed, err = samlsp.ParseSignedMetadata(raw, certs)
		}
	} else if src.entityID != "" {
		ed, err = samlsp.ParseMetadataByEntityID(raw, src.entityID)
	} else {
		ed, err = samlsp.ParseMetadata(raw)
	}
	if err != nil {
		return nil, err
	}
	if src.entityID != "" && ed.EntityID != src.entityID {
		return nil, fmt.Errorf("the metadata describes %q, not %q", ed.EntityID, src.entityID)
	}
	return ed, nil
}

func readLimited(open func() (io.ReadCloser, error)) ([]byte, error) {
	rc, err := open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	raw, err := io.ReadAll(io.LimitReader(rc, maxSAMLMetadata+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxSAMLMetadata {
		return nil, errors.New("metadata too large")
	}
	return raw, nil
}

// ---- replay records ------------------------------------------------------------------

// JTI kinds of SAML message IDs: each is accepted once, on every instance.
const (
	jtiSAMLAuthn     = "saml_authn"     // an AuthnRequest received (identity provider)
	jtiSAMLLogout    = "saml_logout"    // a LogoutRequest received (identity provider)
	jtiSAMLAssertion = "saml_assertion" // an assertion received (service provider)
	jtiSAMLLibrary   = "saml_lib"       // the IDs the SAML library records itself
)

// samlReplay is the SAML library's replay cache on the jtis table.
type samlReplay struct {
	s     *Server
	owner string // the entity whose IDs these are
}

func (c samlReplay) Consume(id string, expiresAt time.Time) error {
	ok, err := c.s.store.UseJTI(context.Background(), jtiSAMLLibrary, c.owner, id, expiresAt.Add(saml.MaxClockSkew).Unix())
	if err != nil {
		return err
	}
	if !ok {
		return saml.ErrAssertionReplayed
	}
	return nil
}

// useSAMLID records a message ID of an entity, and reports false for one seen before.
func (s *Server) useSAMLID(ctx context.Context, kind, entity, id string, until time.Time) (bool, error) {
	if id == "" || len(id) > 256 {
		return false, nil
	}
	return s.store.UseJTI(ctx, kind, entity, id, until.Add(saml.MaxClockSkew).Unix())
}

// ---- signing -------------------------------------------------------------------------

// samlSigningContext signs with a key: RSA-SHA256 or ECDSA-SHA256, exclusive
// canonicalization, the certificate in KeyInfo.
func samlSigningContext(k *keys.CertKey) (*dsig.SigningContext, error) {
	ctx, err := dsig.NewSigningContext(k.Signer, [][]byte{k.Cert.Raw})
	if err != nil {
		return nil, err
	}
	ctx.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	method := dsig.RSASHA256SignatureMethod
	if k.RSA() == nil {
		method = dsig.ECDSASHA256SignatureMethod
	}
	if err := ctx.SetSignatureMethod(method); err != nil {
		return nil, err
	}
	return ctx, nil
}

// signedSignature signs el (enveloped) and returns the Signature element alone, for the
// message to place where its schema puts it (after the Issuer).
func signedSignature(ctx *dsig.SigningContext, el *etree.Element) (*etree.Element, error) {
	signed, err := ctx.SignEnveloped(el)
	if err != nil {
		return nil, err
	}
	children := signed.ChildElements()
	sig := children[len(children)-1]
	if sig.Tag != "Signature" {
		return nil, errors.New("no signature made")
	}
	return sig, nil
}

func xmlBytes(el *etree.Element) ([]byte, error) {
	doc := etree.NewDocument()
	doc.SetRoot(el)
	return doc.WriteToBytes()
}

func samlID() string { return "_" + strings.ToLower(store.NewID()) + strings.ToLower(store.NewID()) }

// ---- the auto-posting form -----------------------------------------------------------

//go:embed saml_post.js
var samlPostJS []byte

// handleSAMLPostJS serves the script that submits a SAML form: a file of its own, so the
// pages keep the strict CSP (no inline script).
func (s *Server) handleSAMLPostJS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.Write(samlPostJS)
}

var samlPostPage = template.Must(template.New("saml-post").Parse(`<!doctype html>
<html lang="{{.Lang}}" dir="{{.Dir}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{.Title}}</title><script src="{{.Script}}" defer></script></head>
<body><form method="post" action="{{.Action}}" id="saml-post">
<input type="hidden" name="{{.Field}}" value="{{.Message}}">
{{if .RelayState}}<input type="hidden" name="RelayState" value="{{.RelayState}}">{{end}}
<p>{{.Title}}</p><button type="submit">{{.Continue}}</button>
</form></body></html>
`))

type samlPostData struct {
	Lang, Dir, Title, Continue, Script string
	Action                             string
	Field, Message, RelayState         string
}

// writeSAMLPost sends a SAML message to another site with the HTTP-POST binding: a page
// whose form the script submits (a button does without script). The page's CSP allows
// posting the form to the destination's origin, and nowhere else.
func (s *Server) writeSAMLPost(w http.ResponseWriter, r *http.Request, action, field string, message []byte, relayState string) {
	u, err := url.Parse(action)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		s.errorPage(w, r, "server_error")
		return
	}
	origin := u.Scheme + "://" + u.Host
	m := s.mailText(r, nil)
	dir := "ltr"
	if strings.HasPrefix(m.cat.Tag, "ar") {
		dir = "rtl"
	}
	var buf bytes.Buffer
	err = samlPostPage.Execute(&buf, samlPostData{
		Lang: m.cat.Tag, Dir: dir, Title: m.T("saml.post.title"), Continue: m.T("saml.post.continue"),
		Script: s.cfg().URL("/saml/post.js"), Action: action, Field: field,
		Message: base64.StdEncoding.EncodeToString(message), RelayState: relayState,
	})
	if err != nil {
		s.errorPage(w, r, "server_error")
		return
	}
	h := w.Header()
	h.Set("Content-Security-Policy", strings.Replace(contentSecurityPolicy, "form-action 'self'", "form-action "+origin, 1))
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Pragma", "no-cache")
	w.Write(buf.Bytes())
}

// ---- the state of a message received by POST -----------------------------------------

// A message posted from another site comes without the browser's cookies (they are
// SameSite=Lax), so the endpoint checks it, keeps what it needs for a few minutes under a
// random token, and sends the browser on to a same-site GET, which has them.
const (
	challengeSAMLSSO = "saml_sso"
	challengeSAMLACS = "saml_acs"
)
