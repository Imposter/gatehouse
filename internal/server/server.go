// Package server is Gatehouse's HTTP layer: the OAuth 2.1 / OpenID Connect provider
// endpoints, upstream login, the JSON API behind the React UI, themes and the admin API.
package server

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"go.opentelemetry.io/otel/trace"

	"github.com/Imposter/gatehouse/internal/appattest"
	"github.com/Imposter/gatehouse/internal/captcha"
	"github.com/Imposter/gatehouse/internal/cimd"
	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/i18n"
	"github.com/Imposter/gatehouse/internal/jwks"
	"github.com/Imposter/gatehouse/internal/keys"
	"github.com/Imposter/gatehouse/internal/ldapdir"
	"github.com/Imposter/gatehouse/internal/limits"
	"github.com/Imposter/gatehouse/internal/mail"
	"github.com/Imposter/gatehouse/internal/metrics"
	"github.com/Imposter/gatehouse/internal/password"
	"github.com/Imposter/gatehouse/internal/secretbox"
	"github.com/Imposter/gatehouse/internal/sms"
	"github.com/Imposter/gatehouse/internal/store"
	"github.com/Imposter/gatehouse/internal/telemetry"
	"github.com/Imposter/gatehouse/internal/theme"
	"github.com/Imposter/gatehouse/internal/upstream"
	"github.com/Imposter/gatehouse/internal/webhooks"
)

const (
	cookieSession = "gh_session"
	cookieBrowser = "gh_browser"
	maxBodyBytes  = 64 << 10

	// The UI's pages; strict, and identical for every HTML and API response.
	contentSecurityPolicy = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; " +
		"connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)

// Options are the parts tests (and unusual deployments) replace.
type Options struct {
	// UpstreamHTTPClient talks to upstream identity providers.
	UpstreamHTTPClient *http.Client
	// CIMDTransport fetches client metadata documents. nil: the address-guarded transport.
	CIMDTransport http.RoundTripper
	// JWKSTransport fetches clients' jwks_uri key sets. nil: the address-guarded transport.
	JWKSTransport http.RoundTripper
	// UI is the built React app (index.html and assets/). Overridden by ui.dir in config.
	UI     fs.FS
	Logger *slog.Logger
	// Mailer sends account emails. nil: SMTP from the config, if configured.
	Mailer mail.Sender
	// BackchannelTransport delivers logout tokens to metadata-document and registered
	// clients. nil: the address-guarded transport. (Configured clients' go directly.)
	BackchannelTransport http.RoundTripper
	// BreachCheckURL replaces the Have I Been Pwned range API (the hash prefix is appended).
	BreachCheckURL string
	// CaptchaVerifyURL replaces the captcha provider's siteverify endpoint.
	CaptchaVerifyURL string
	// SMSBaseURL replaces https://api.twilio.com and https://verify.twilio.com (for tests).
	SMSBaseURL string
	// SendGridBaseURL replaces https://api.sendgrid.com (for tests).
	SendGridBaseURL string
	// TwilioEmailBaseURL replaces https://comms.twilio.com (for tests).
	TwilioEmailBaseURL string
	// WebhookTransport delivers webhook messages. nil: http.DefaultTransport.
	WebhookTransport http.RoundTripper
	// Metrics records the server's metrics. nil: none.
	Metrics *metrics.Metrics
	// TracerProvider records spans: outbound HTTP and Redis here, requests in Instrument.
	// nil: no tracing (nothing is instrumented).
	TracerProvider trace.TracerProvider
	// ConfigSyncInterval is how often the runtime configuration's version is read.
	// Default 2s.
	ConfigSyncInterval time.Duration
	// ConfigFile is the config file the server was loaded from. With it, clients, resources
	// and roles made through the admin API and the CLI are written to the file (unless
	// admin.runtime_config is true), and Reload applies the file once written.
	ConfigFile string
	Reload     func() error
	// InstanceID is the ID this process records itself as in the database's instances
	// (serve's heartbeat): the console marks it as the instance answering. "": none.
	InstanceID string
	// SAMLMetadataTransport fetches SAML metadata documents (metadata_url). nil: the
	// address-guarded transport.
	SAMLMetadataTransport http.RoundTripper
	// AppleURL replaces https://appleid.apple.com (for tests).
	AppleURL string
	// AttestRoots replace Apple's and Google's app attestation roots (for tests).
	AttestRoots *AttestRoots
	// AndroidStatusURL replaces Google's list of revoked attestation keys (for tests).
	AndroidStatusURL string
}

// AttestRoots are the certificates app attestation evidence must chain to.
type AttestRoots struct{ Apple, Android []*x509.Certificate }

type Server struct {
	// base is the realm's configuration as loaded from the file; conf is the snapshot in
	// use: base with the runtime-defined clients, resources and roles (runtime.go).
	base       *config.Config
	conf       atomic.Pointer[config.Config]
	runtime    runtimeState
	store      *store.Store
	keys       *keys.Set
	cimd       *cimd.Fetcher
	jwks       *jwks.Fetcher
	log        *slog.Logger
	ui         fs.FS
	themes     *theme.Set
	zips       sync.Map // of *zipped, by name: compress.go
	upHTTP     *http.Client
	upMu       sync.Mutex
	upstreams  map[string]upstream.Provider
	appleURL   string // replaces Apple's address (tests)
	limits     map[string]*limits.Limiter
	refusals   refusalLimits
	mux        *http.ServeMux
	mailer     mail.Sender
	mailQuota  *limits.Quota
	smsQuota   *limits.HourAndDay
	sms        sms.Provider
	mailWorker mailWorker
	notices    limits.Once
	// texting is the text-message notices being sent in the background (Close waits).
	texting  sync.WaitGroup
	shared   *limits.Redis // Redis, when configured (one client for every realm)
	box      *secretbox.Box
	webauthn *webauthn.WebAuthn
	// Back-channel notifications (logout tokens, CIBA pings): their HTTP clients, and the
	// worker's wake-up.
	bcConfigured, bcOther *http.Client
	deliveries            deliveryWorker
	// passwords checks new passwords (passwords in the config).
	passwords password.Checker
	captcha   *captcha.Verifier // nil without captcha
	failures  limits.Counts     // for captcha after_failures mode, without Redis
	// The realm's offered languages, for matching (i18n.go).
	matcher     *i18n.Matcher
	matcherOnce sync.Once
	// Webhooks: their HTTP client and the worker's wake-up.
	webhookHTTP   *http.Client
	webhookWorker deliveryWorker
	metrics       *metrics.Metrics
	// LDAP directories' connections (ldap.go), made on first use.
	ldapMu   sync.Mutex
	ldapDirs map[string]*ldapdir.Directory
	saml     *samlState
	// The config file that entity changes are written to, and how the change is applied.
	configFile   string
	reloadConfig func() error
	instanceID   string
	// App attestation (attest.go).
	attestRoots   AttestRoots
	androidStatus *appattest.StatusList
}

// cfg is the realm's configuration in use. A request that reads it more than once may see
// two snapshots when the runtime configuration changes meanwhile; each is whole.
func (s *Server) cfg() *config.Config { return s.conf.Load() }

// withConfig sets a server's configuration (for New, and tests that build a bare Server).
func withConfig(s *Server, cfg *config.Config) *Server {
	s.base = cfg
	s.conf.Store(cfg)
	return s
}

func New(cfg *config.Config, st *store.Store, ks *keys.Set, opts Options) (*Server, error) {
	s := &Server{
		base:      cfg,
		store:     st,
		keys:      ks,
		log:       opts.Logger,
		upHTTP:    opts.UpstreamHTTPClient,
		upstreams: map[string]upstream.Provider{},
		metrics:   opts.Metrics,

		configFile:   opts.ConfigFile,
		reloadConfig: opts.Reload,
		instanceID:   opts.InstanceID,
	}
	s.conf.Store(cfg)
	// Every audited action can go on to the realm's webhooks: the store queues it with
	// the audit row.
	if r := webhooks.NewRouter(cfg); r != nil {
		s.store = st.WithEvents(r)
	}
	// Outbound requests get client spans when tracing is on (telemetry.Transport); without
	// it, the clients are as they are.
	tp := opts.TracerProvider
	s.webhookHTTP = telemetry.Client(newWebhookClient(opts.WebhookTransport), tp, "webhook")
	if s.log == nil {
		s.log = slog.Default()
	}
	s.appleURL = opts.AppleURL
	if s.upHTTP == nil {
		s.upHTTP = &http.Client{Timeout: 10 * time.Second}
	}
	s.upHTTP = telemetry.Client(s.upHTTP, tp, "upstream")
	s.passwords = password.Checker{BreachURL: opts.BreachCheckURL, HTTP: telemetry.Client(&http.Client{}, tp, "breach_check")}
	if s.passwords.BreachURL == "" {
		s.passwords.BreachURL = password.DefaultBreachURL
	}
	if cfg.Captcha.Enabled() {
		s.captcha = captcha.New(&cfg.Captcha, opts.CaptchaVerifyURL)
		s.captcha.HTTP = telemetry.Client(s.captcha.HTTP, tp, "captcha")
	}
	cimdRT, jwksRT, bcRT := opts.CIMDTransport, opts.JWKSTransport, opts.BackchannelTransport
	if tp != nil {
		if cimdRT == nil {
			cimdRT = cimd.GuardedTransport(cfg.CIMD.Timeout.D())
		}
		if jwksRT == nil {
			jwksRT = jwks.GuardedTransport()
		}
		if bcRT == nil {
			bcRT = cimd.GuardedTransport(deliveryTimeout)
		}
		cimdRT, jwksRT, bcRT = telemetry.Transport(cimdRT, tp, "client_metadata"), telemetry.Transport(jwksRT, tp, "jwks"), telemetry.Transport(bcRT, tp, "backchannel")
	}
	s.attestRoots = AttestRoots{Apple: appattest.AppleRoots(), Android: appattest.AndroidRoots()}
	if opts.AttestRoots != nil {
		s.attestRoots = *opts.AttestRoots
	}
	s.androidStatus = &appattest.StatusList{URL: appattest.AndroidStatusURL, HTTP: telemetry.Client(&http.Client{Timeout: 10 * time.Second}, tp, "android_attestation")}
	if opts.AndroidStatusURL != "" {
		s.androidStatus.URL = opts.AndroidStatusURL
	}
	s.cimd = cimd.New(&cfg.CIMD, st, cimdRT)
	s.jwks = jwks.New(jwksRT)
	s.bcConfigured, s.bcOther = newDeliveryClients(bcRT)
	s.bcConfigured = telemetry.Client(s.bcConfigured, tp, "backchannel")
	s.ui = opts.UI
	if cfg.UI.Dir != "" {
		s.ui = osDirFS(cfg.UI.Dir)
	}
	themes, err := theme.Load(cfg.UI.ThemesDir)
	if err != nil {
		return nil, err
	}
	s.themes = themes
	for _, name := range []string{cfg.UI.Theme, cfg.CIMD.Theme} {
		if name != "" && !themes.Has(name) {
			return nil, errors.New("theme " + name + " is not defined")
		}
	}
	for _, c := range cfg.Clients {
		if c.Theme != "" && !themes.Has(c.Theme) {
			return nil, errors.New("client " + c.ID + ": theme " + c.Theme + " is not defined")
		}
	}
	for _, rs := range cfg.Resources {
		if rs.Theme != "" && !themes.Has(rs.Theme) {
			return nil, errors.New("resource " + rs.URL + ": theme " + rs.Theme + " is not defined")
		}
	}
	for _, sp := range cfg.SAMLServiceProviders {
		if sp.Theme != "" && !themes.Has(sp.Theme) {
			return nil, errors.New("saml service provider " + sp.EntityID + ": theme " + sp.Theme + " is not defined")
		}
	}
	samlRT := opts.SAMLMetadataTransport
	if samlRT == nil {
		samlRT = cimd.GuardedTransport(10 * time.Second)
	}
	if err := s.initSAML(cfg, telemetry.Transport(samlRT, tp, "saml_metadata")); err != nil {
		return nil, err
	}
	s.mailQuota = &limits.Quota{}
	s.smsQuota = limits.NewHourAndDay()
	if cfg.SMSEnabled() {
		client := telemetry.Client(&http.Client{Timeout: cfg.SMS.Timeout.D() + time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}}, tp, "sms")
		s.sms = sms.New(&cfg.SMS, opts.SMSBaseURL, client)
	}
	s.mailer = opts.Mailer
	if s.mailer == nil && cfg.SMTP.Enabled() {
		s.mailer = mail.NewSMTP(&cfg.SMTP)
	}
	if s.mailer == nil && cfg.SendGrid.Enabled() {
		client := telemetry.Client(&http.Client{Timeout: cfg.SendGrid.Timeout.D(), CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}}, tp, "sendgrid")
		s.mailer = mail.NewSendGrid(&cfg.SendGrid, opts.SendGridBaseURL, client)
	}
	if s.mailer == nil && cfg.TwilioEmail.Enabled() {
		client := telemetry.Client(&http.Client{Timeout: cfg.TwilioEmail.Timeout.D(), CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}}, tp, "twilio_email")
		s.mailer = mail.NewTwilioEmail(&cfg.TwilioEmail, opts.TwilioEmailBaseURL, client)
	}
	if s.box, err = secretbox.Load(cfg.SecretKeyFile); err != nil {
		return nil, err
	}
	if cfg.PasskeysEnabled() {
		if s.webauthn, err = s.newWebAuthn(); err != nil {
			return nil, err
		}
	}
	s.refusals = newRefusalLimits()
	s.limits = map[string]*limits.Limiter{
		"authorize": limits.NewLimiter(cfg.RateLimits.Authorize),
		"token":     limits.NewLimiter(cfg.RateLimits.Token),
		"api":       limits.NewLimiter(cfg.RateLimits.API),
		"register":  limits.NewLimiter(cfg.RateLimits.Register),
		"login":     limits.NewLimiter(cfg.RateLimits.Login),
		"scim":      limits.NewLimiter(cfg.RateLimits.SCIM),
		// Wrong device user codes (counted only when wrong; see apiDeviceCode).
		"device_guess": limits.NewLimiter(deviceGuessesPerMinute),
	}
	for _, name := range widerGroups {
		l := s.limits[name]
		for _, wd := range wider {
			s.limits[name+wd.name] = limits.NewLimiter(int(l.PerMinute) * wd.factor)
		}
	}
	if cfg.Redis.Enabled() {
		if s.shared, err = limits.NewRedis(&cfg.Redis, s.box.Subkey("redis-keys"), tp); err != nil {
			return nil, err
		}
		// Not fatal: until Redis answers, each instance counts on its own.
		if err := s.shared.Ping(context.Background()); err != nil {
			s.log.Warn("redis not reachable at start; limits are per instance until it is", "err", err)
		}
	}
	if opts.ConfigSyncInterval > 0 {
		s.runtime.every = opts.ConfigSyncInterval
	}
	// The runtime-defined clients, resources and roles, before the first request. A
	// database that can't be read now is read again by RunConfigSync.
	if err := s.reloadRuntime(context.Background(), true); err != nil {
		s.log.Warn("runtime configuration not read at start", "err", err)
	}
	s.mux = http.NewServeMux()
	s.routes(s.mux, "")
	return s, nil
}

// Close releases the connections the server holds besides the store's (Redis).
func (s *Server) Close() error {
	s.texting.Wait()
	if s.shared != nil {
		return s.shared.Close()
	}
	return nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	r = s.prepare(w, r)
	s.setHSTS(w)
	s.mux.ServeHTTP(w, r)
}

// prepare sets the headers every response gets, whatever realm (if any) it is for, and
// records the client's address.
func (s *Server) prepare(w http.ResponseWriter, r *http.Request) *http.Request {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Content-Security-Policy", contentSecurityPolicy)
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	return r.WithContext(context.WithValue(r.Context(), ipKey{}, s.clientIP(r)))
}

func (s *Server) setHSTS(w http.ResponseWriter) {
	if strings.HasPrefix(s.cfg().Issuer, "https://") {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
	}
}

// wrap is every route's handler: the realm's own response headers.
func (s *Server) wrap(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		noteRoute(r)
		s.setHSTS(w)
		h.ServeHTTP(w, r)
	})
}

// Realm is the realm this server is for.
func (s *Server) Realm() string { return s.cfg().RealmID() }

// routes registers the realm's routes on m. With host set, every pattern is for that host
// only (realms on different hosts share one mux).
func (s *Server) routes(m *http.ServeMux, host string) {
	p := s.cfg().IssuerPath()
	handle := func(pattern string, h http.Handler) { m.Handle(withHost(pattern, host), s.wrap(h)) }
	handleFunc := func(pattern string, h http.HandlerFunc) { handle(pattern, h) }

	disc := cors(http.HandlerFunc(s.handleDiscovery))
	handle("GET "+p+"/.well-known/openid-configuration", disc)
	handle("GET /.well-known/oauth-authorization-server"+p, disc)
	if p != "" {
		handle("GET /.well-known/openid-configuration"+p, disc)
		handle("GET "+p+"/.well-known/oauth-authorization-server", disc)
	}
	handle("GET "+p+"/jwks.json", cors(http.HandlerFunc(s.handleJWKS)))
	handle(p+"/authorize", s.limit("authorize", http.HandlerFunc(s.handleAuthorize)))
	handle(p+"/token", cors(s.limit("token", http.HandlerFunc(s.handleToken))))
	handle(p+"/revoke", cors(s.limit("token", http.HandlerFunc(s.handleRevoke))))
	handle(p+"/par", cors(s.limit("token", http.HandlerFunc(s.handlePAR))))
	// Not cors: in-app sign-in is for native apps, never for pages (inapp.go).
	handle(p+"/authorize-challenge", s.limit("login", http.HandlerFunc(s.handleAuthorizeChallenge)))
	handle(p+attestationChallengePath, s.limit("token", http.HandlerFunc(s.handleAttestationChallenge)))
	handle(p+attestationPath, s.limit("token", http.HandlerFunc(s.handleAttestation)))
	handle(p+"/introspect", s.limit("token", http.HandlerFunc(s.handleIntrospect)))
	handle(p+"/device_authorization", cors(s.limit("token", http.HandlerFunc(s.handleDeviceAuthorization))))
	handle("GET "+p+"/device", s.limit("authorize", http.HandlerFunc(s.handleDevicePage)))
	handle(p+"/bc-authorize", s.limit("token", http.HandlerFunc(s.handleBackchannelAuthorize)))
	handle(p+"/userinfo", cors(s.limit("api", http.HandlerFunc(s.handleUserinfo))))
	handle(p+"/logout", s.limit("api", http.HandlerFunc(s.handleEndSession)))
	if s.cfg().DCR.Enabled {
		handle(p+"/register", cors(s.limit("register", http.HandlerFunc(s.handleRegister))))
	}
	handle("GET "+p+"/login/{upstream}", s.limit("authorize", http.HandlerFunc(s.handleUpstreamLogin)))
	handle("GET "+p+"/callback/{upstream}", s.limit("authorize", http.HandlerFunc(s.handleUpstreamCallback)))
	// Some providers answer with a cross-site POST, finished by the GET it redirects to
	// (upstream_post.go).
	handle("POST "+p+"/callback/{upstream}", s.limit("authorize", http.HandlerFunc(s.handleUpstreamPost)))
	handle("GET "+p+"/callback/{upstream}/continue", s.limit("authorize", http.HandlerFunc(s.handleUpstreamContinue)))
	// SAML: the identity provider (saml_idp.go) and SAML upstreams (saml_sp.go).
	handle("GET "+p+"/saml/metadata", http.HandlerFunc(s.handleSAMLMetadata))
	handle(p+"/saml/sso", s.limit("authorize", http.HandlerFunc(s.handleSAMLSSO)))
	handle("GET "+p+"/saml/sso/continue", s.limit("authorize", http.HandlerFunc(s.handleSAMLSSOContinue)))
	handle("GET "+p+"/saml/sso/start", s.limit("authorize", http.HandlerFunc(s.handleSAMLIdPInitiated)))
	handle(p+"/saml/slo", s.limit("authorize", http.HandlerFunc(s.handleSAMLSLO)))
	handle("GET "+p+"/saml/post.js", http.HandlerFunc(s.handleSAMLPostJS))
	handle("GET "+p+"/saml/sp/{upstream}", http.HandlerFunc(s.handleSAMLSPMetadata))
	handle("POST "+p+"/saml/acs/{upstream}", s.limit("authorize", http.HandlerFunc(s.handleSAMLACS)))
	handle("GET "+p+"/saml/acs/{upstream}/continue", s.limit("authorize", http.HandlerFunc(s.handleSAMLACSContinue)))
	handle("GET "+p+"/account", s.limit("authorize", http.HandlerFunc(s.handleAccountEntry)))

	api := func(pattern string, h http.HandlerFunc) { handle(pattern, s.limit("api", h)) }
	api("GET "+p+"/api/v1/interactions/{id}", s.apiInteraction)
	api("POST "+p+"/api/v1/interactions/{id}/consent", s.apiConsent)
	api("POST "+p+"/api/v1/interactions/{id}/logout", s.apiLogoutConfirm)
	api("POST "+p+"/api/v1/interactions/{id}/device", s.apiDeviceDecision)
	api("GET "+p+"/api/v1/account", s.apiAccount)
	api("DELETE "+p+"/api/v1/account/grants/{id}", s.apiAccountRevokeGrant)
	api("DELETE "+p+"/api/v1/account/sessions", s.apiAccountRevokeOtherSessions)
	api("DELETE "+p+"/api/v1/account/sessions/{id}", s.apiAccountRevokeSession)
	api("POST "+p+"/api/v1/account/logout", s.apiAccountLogout)
	api("GET "+p+"/api/v1/account/ciba", s.apiAccountCIBA)
	api("POST "+p+"/api/v1/account/ciba/{id}", s.apiAccountCIBADecision)
	api("GET "+p+"/api/v1/config", s.apiConfig)
	api("POST "+p+"/api/v1/locale", s.apiSetLocale)
	api("POST "+p+"/api/v1/interactions/{id}/organization", s.apiChooseOrg)
	api("PATCH "+p+"/api/v1/account/attributes", s.apiUpdateAttributes)
	api("GET "+p+"/api/v1/account/organizations", s.apiAccountOrgs)
	api("POST "+p+"/api/v1/account/invitations/{id}/accept", s.apiAcceptInvite)
	api("DELETE "+p+"/api/v1/account/invitations/{id}", s.apiDeclineInvite)
	api("GET "+p+"/api/v1/account/organizations/{org}", s.apiOrgMembers)
	api("POST "+p+"/api/v1/account/organizations/{org}/invitations", s.apiOrgInvite)
	api("DELETE "+p+"/api/v1/account/organizations/{org}/invitations/{id}", s.apiOrgRevokeInvite)
	api("PUT "+p+"/api/v1/account/organizations/{org}/members/{user}", s.apiOrgSetMember)
	api("DELETE "+p+"/api/v1/account/organizations/{org}/members/{user}", s.apiOrgRemoveMember)

	// Signing in inside an interaction.
	handle("GET "+p+"/resume", s.limit("authorize", http.HandlerFunc(s.handleResume)))
	auth := func(pattern string, h http.HandlerFunc) { handle(pattern, s.limit("login", h)) }
	auth("POST "+p+"/api/v1/interactions/{id}/password", s.apiPasswordLogin)
	auth("POST "+p+"/api/v1/interactions/{id}/mfa", s.apiMFA)
	auth("POST "+p+"/api/v1/interactions/{id}/passkey/begin", s.apiPasskeyBegin)
	auth("POST "+p+"/api/v1/interactions/{id}/passkey/finish", s.apiPasskeyFinish)
	auth("POST "+p+"/api/v1/interactions/{id}/signup", s.apiSignup)
	auth("POST "+p+"/api/v1/interactions/{id}/email-code", s.apiEmailCode)
	auth("POST "+p+"/api/v1/interactions/{id}/email-code/verify", s.apiEmailCodeVerify)
	auth("POST "+p+"/api/v1/interactions/{id}/mfa/send", s.apiMFASend)
	api("GET "+p+"/api/v1/interactions/{id}/actions", s.apiGetActions)
	api("POST "+p+"/api/v1/interactions/{id}/actions/terms", s.apiAcceptTerms)
	api("POST "+p+"/api/v1/interactions/{id}/actions/continue", s.apiActionsContinue)
	auth("POST "+p+"/api/v1/email/login", s.apiEmailLogin)
	auth("POST "+p+"/api/v1/device", s.apiDeviceCode)
	// Email links.
	auth("POST "+p+"/api/v1/password/forgot", s.apiForgotPassword)
	auth("POST "+p+"/api/v1/links/inspect", s.apiInspectLink)
	auth("POST "+p+"/api/v1/password/reset", s.apiSetPassword)
	auth("POST "+p+"/api/v1/email/verify", s.apiVerifyEmail)
	auth("POST "+p+"/api/v1/email/verify/login", s.apiVerifyByLogin)
	// Managing the account.
	api("PATCH "+p+"/api/v1/account/profile", s.apiUpdateProfile)
	api("POST "+p+"/api/v1/account/email", s.apiChangeEmail)
	auth("POST "+p+"/api/v1/account/email/resend", s.apiResendVerification)
	auth("POST "+p+"/api/v1/account/password", s.apiChangePassword)
	api("DELETE "+p+"/api/v1/account/password", s.apiRemovePassword)
	api("POST "+p+"/api/v1/account/totp", s.apiTOTPSetup)
	auth("POST "+p+"/api/v1/account/totp/confirm", s.apiTOTPConfirm)
	api("DELETE "+p+"/api/v1/account/totp", s.apiTOTPRemove)
	auth("POST "+p+"/api/v1/account/phone", s.apiPhoneStart)
	auth("POST "+p+"/api/v1/account/phone/verify", s.apiPhoneVerify)
	api("DELETE "+p+"/api/v1/account/phone", s.apiPhoneRemove)
	api("POST "+p+"/api/v1/account/recovery-codes", s.apiRecoveryCodes)
	api("POST "+p+"/api/v1/account/passkeys/begin", s.apiPasskeyRegisterBegin)
	api("POST "+p+"/api/v1/account/passkeys/finish", s.apiPasskeyRegisterFinish)
	api("DELETE "+p+"/api/v1/account/passkeys/{id}", s.apiPasskeyDelete)
	api("DELETE "+p+"/api/v1/account/identities/{id}", s.apiUnlinkIdentity)
	api("DELETE "+p+"/api/v1/account", s.apiDeleteAccount)
	api("POST "+p+"/api/v1/account/link/{upstream}", s.apiLinkStart)

	s.scimRoutes(handle, p)

	handleFunc("GET "+p+"/theme/{name}/theme.css", s.handleThemeCSS)
	handleFunc("GET "+p+"/theme/{name}/theme.json", s.handleThemeJSON)
	handleFunc("GET "+p+"/theme/{name}/assets/{file}", s.handleThemeAsset)

	handleFunc("GET "+p+"/ui/assets/{file...}", s.handleUIAsset)
	handleFunc("GET "+p+"/ui/locales/{file}", s.handleCatalog)
	handleFunc("GET "+p+"/ui/{page}", s.handleUIPage)
	handleFunc("GET "+p+"/ui/{$}", s.handleUIPage)

	if s.cfg().AdminEnabled() || s.cfg().Console() != nil {
		// The admin API: the admin token, or the console's session (console.go).
		admin := func(pattern string, need adminNeed, h http.HandlerFunc) {
			handle(pattern, s.limit("api", s.adminRoute(need, h)))
		}
		admin("GET "+p+"/admin/api/v1/users", needView, s.adminUsers)
		admin("POST "+p+"/admin/api/v1/users", needOperate, s.adminInvite)
		admin("GET "+p+"/admin/api/v1/users/{id}", needView, s.adminGetUser)
		admin("PATCH "+p+"/admin/api/v1/users/{id}", needAdmin, s.adminUpdateUser)
		admin("DELETE "+p+"/admin/api/v1/users/{id}/passkeys/{pk}", needOperateFresh, s.adminDeletePasskey)
		admin("DELETE "+p+"/admin/api/v1/users/{id}/identities/{identity}", needOperateFresh, s.adminUnlinkIdentity)
		admin("POST "+p+"/admin/api/v1/users/{id}/sessions/revoke", needOperate, s.adminRevokeUserSessions)
		admin("DELETE "+p+"/admin/api/v1/users/{id}", needAdminFresh, s.adminDeleteUser)
		admin("POST "+p+"/admin/api/v1/users/{id}/reset-link", needOperateFresh, s.adminResetLink)
		admin("POST "+p+"/admin/api/v1/users/{id}/reset-mfa", needOperateFresh, s.adminResetMFA)
		admin("POST "+p+"/admin/api/v1/users/{id}/disable", needOperate, s.adminSetDisabled(true))
		admin("POST "+p+"/admin/api/v1/users/{id}/enable", needOperate, s.adminSetDisabled(false))
		admin("POST "+p+"/admin/api/v1/users/{id}/unlock", needOperate, s.adminUnlock)
		admin("PUT "+p+"/admin/api/v1/users/{id}/required-actions", needOperate, s.adminSetRequiredActions)
		admin("DELETE "+p+"/admin/api/v1/users/{id}/sessions/{session}", needOperate, s.adminRevokeUserSession)
		admin("POST "+p+"/admin/api/v1/users/{id}/impersonate", needOperateFresh, s.adminImpersonate)
		admin("GET "+p+"/admin/api/v1/grants", needView, s.adminGrants)
		admin("POST "+p+"/admin/api/v1/grants/{id}/revoke", needOperate, s.adminRevokeGrant)
		admin("GET "+p+"/admin/api/v1/audit", needView, s.adminAuditPage)
		admin("GET "+p+"/admin/api/v1/audit/events", needView, s.adminAuditEvents)
		admin("GET "+p+"/admin/api/v1/attributes", needView, s.adminAttributes)
		admin("GET "+p+"/admin/api/v1/stats", needView, s.adminStats)
		admin("GET "+p+"/admin/api/v1/instances", needView, s.adminInstances)
		admin("GET "+p+"/admin/api/v1/settings", needView, s.adminSettings)
		admin("GET "+p+"/admin/api/v1/settings/schema", needView, s.adminSettingsSchema)
		admin("GET "+p+"/admin/api/v1/settings/words", needView, s.adminSettingsWords)
		admin("GET "+p+"/admin/api/v1/features", needView, s.adminFeatures)
		admin("POST "+p+"/admin/api/v1/settings/preview", needAdminFresh, s.adminPreviewSetting)
		admin("PUT "+p+"/admin/api/v1/settings", needAdminFresh, s.adminPutSetting)
		admin("GET "+p+"/admin/api/v1/clients", needView, s.adminClients)
		admin("POST "+p+"/admin/api/v1/clients", needAdminFresh, s.adminPutEntity(config.KindClient, true))
		admin("GET "+p+"/admin/api/v1/clients/{id}", needView, s.adminGetClient)
		admin("PUT "+p+"/admin/api/v1/clients/{id}", needAdminFresh, s.adminPutEntity(config.KindClient, false))
		admin("DELETE "+p+"/admin/api/v1/clients/{id}", needAdminFresh, s.adminDeleteEntity(config.KindClient))
		admin("POST "+p+"/admin/api/v1/clients/{id}/secret", needAdminFresh, s.adminRotateSecret(config.KindClient))
		admin("GET "+p+"/admin/api/v1/resources", needView, s.adminEntities(config.KindResource, "resources"))
		admin("POST "+p+"/admin/api/v1/resources", needAdminFresh, s.adminPutEntity(config.KindResource, true))
		admin("GET "+p+"/admin/api/v1/resource", needView, s.adminGetEntity(config.KindResource))
		admin("PUT "+p+"/admin/api/v1/resource", needAdminFresh, s.adminPutEntity(config.KindResource, false))
		admin("DELETE "+p+"/admin/api/v1/resource", needAdminFresh, s.adminDeleteEntity(config.KindResource))
		admin("POST "+p+"/admin/api/v1/resource/secret", needAdminFresh, s.adminRotateSecret(config.KindResource))
		admin("GET "+p+"/admin/api/v1/roles", needView, s.adminEntities(config.KindRole, "roles"))
		admin("GET "+p+"/admin/api/v1/roles/{name}", needView, s.adminGetEntity(config.KindRole))
		admin("POST "+p+"/admin/api/v1/roles/{name}", needAdminFresh, s.adminPutEntity(config.KindRole, true))
		admin("PUT "+p+"/admin/api/v1/roles/{name}", needAdminFresh, s.adminPutEntity(config.KindRole, false))
		admin("DELETE "+p+"/admin/api/v1/roles/{name}", needAdminFresh, s.adminDeleteEntity(config.KindRole))
		admin("GET "+p+"/admin/api/v1/groups", needView, s.adminGroups)
		admin("POST "+p+"/admin/api/v1/groups", needAdmin, s.adminCreateGroup)
		admin("GET "+p+"/admin/api/v1/groups/{name}", needView, s.adminGetGroup)
		admin("PATCH "+p+"/admin/api/v1/groups/{name}", needAdmin, s.adminUpdateGroup)
		admin("DELETE "+p+"/admin/api/v1/groups/{name}", needAdmin, s.adminDeleteGroup)
		admin("POST "+p+"/admin/api/v1/groups/{name}/members", needOperate, s.adminAddGroupMember)
		admin("DELETE "+p+"/admin/api/v1/groups/{name}/members/{user}", needOperate, s.adminRemoveGroupMember)
		admin("GET "+p+"/admin/api/v1/users/{id}/access", needView, s.adminUserAuthz)
		admin("POST "+p+"/admin/api/v1/users/{id}/roles", needAdminFresh, s.adminAssignRole)
		admin("DELETE "+p+"/admin/api/v1/users/{id}/roles/{role}", needAdminFresh, s.adminUnassignRole)
		admin("GET "+p+"/admin/api/v1/users/{id}/attributes", needView, s.adminUserAttributes)
		admin("PATCH "+p+"/admin/api/v1/users/{id}/attributes", needAdmin, s.adminSetAttributes)
		admin("GET "+p+"/admin/api/v1/organizations", needView, s.adminOrgs)
		admin("POST "+p+"/admin/api/v1/organizations", needAdmin, s.adminCreateOrg)
		admin("GET "+p+"/admin/api/v1/organizations/{org}", needView, s.adminGetOrg)
		admin("PATCH "+p+"/admin/api/v1/organizations/{org}", needAdmin, s.adminUpdateOrg)
		admin("DELETE "+p+"/admin/api/v1/organizations/{org}", needAdminFresh, s.adminDeleteOrg)
		admin("PUT "+p+"/admin/api/v1/organizations/{org}/members/{user}", needAdmin, s.adminSetOrgMember)
		admin("DELETE "+p+"/admin/api/v1/organizations/{org}/members/{user}", needAdmin, s.adminRemoveOrgMember)
		admin("POST "+p+"/admin/api/v1/organizations/{org}/invitations", needAdmin, s.adminInviteToOrg)
		admin("DELETE "+p+"/admin/api/v1/organizations/{org}/invitations/{id}", needAdmin, s.adminRevokeOrgInvite)
		admin("GET "+p+"/admin/api/v1/webhooks", needView, s.adminWebhooks)
		admin("GET "+p+"/admin/api/v1/saml", needView, s.adminSAML)
		admin("GET "+p+"/admin/api/v1/webhooks/{id}/deliveries", needView, s.adminWebhookDeliveries)
		admin("POST "+p+"/admin/api/v1/webhooks/{id}/deliveries/{delivery}/redeliver", needOperate, s.adminRedeliverWebhook)
		admin("POST "+p+"/admin/api/v1/webhooks/{id}/test", needOperate, s.adminTestWebhook)
		admin("POST "+p+"/admin/api/v1/mail/test", needAdmin, s.adminTestMail)
		admin("POST "+p+"/admin/api/v1/sms/test", needAdmin, s.adminTestSMS)
		admin("GET "+p+"/admin/api/v1/directories", needView, s.adminDirectories)
		admin("POST "+p+"/admin/api/v1/directories/{id}/sync", needOperate, s.adminSyncDirectory)
		admin("GET "+p+"/admin/api/v1/scim", needView, s.adminSCIM)
	}
	if s.cfg().Console() != nil {
		api("GET "+p+"/admin/api/v1/console/session", s.adminConsoleSession)
		handle("GET "+p+"/admin/login", s.limit("authorize", http.HandlerFunc(s.handleConsoleLogin)))
		handleFunc("GET "+p+"/admin/{$}", s.handleConsolePage)
		handleFunc("GET "+p+"/admin/assets/{file...}", s.handleUIAsset)
		handleFunc("GET "+p+"/admin", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, s.cfg().URL("/admin/"), http.StatusSeeOther)
		})
	}
	api("POST "+p+"/api/v1/account/impersonation/end", s.apiEndImpersonation)
	handleFunc("GET "+p+"/healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, healthOK)
	})
	handleFunc("GET "+p+"/readyz", s.handleReady)
}

// withHost puts host into a mux pattern ("GET /x" becomes "GET host/x").
func withHost(pattern, host string) string {
	if host == "" {
		return pattern
	}
	if method, path, ok := strings.Cut(pattern, " "); ok {
		return method + " " + host + path
	}
	return host + pattern
}

// ---- request helpers -----------------------------------------------------------------------

type ipKey struct{}

func ipFrom(ctx context.Context) string { v, _ := ctx.Value(ipKey{}).(string); return v }

// clientIP is the peer address, or the nearest untrusted X-Forwarded-For entry when the
// peer is a trusted proxy.
func (s *Server) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	if ip == nil || !s.cfg().TrustedProxy(ip) {
		return host
	}
	parts := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
	for i := len(parts) - 1; i >= 0; i-- {
		cand := net.ParseIP(strings.TrimSpace(parts[i]))
		if cand == nil {
			break
		}
		if !s.cfg().TrustedProxy(cand) {
			return cand.String()
		}
		host = cand.String()
	}
	return host
}

func cors(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Origin") != "" {
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, DPoP")
			w.Header().Set("Access-Control-Expose-Headers", "DPoP-Nonce, WWW-Authenticate")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
			w.Header().Set("Access-Control-Max-Age", "600")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		h.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

// healthOK is the answer of /healthz.
var healthOK = struct {
	Status string `json:"status"`
}{"ok"}

type oauthError struct {
	Error       string `json:"error"`
	Description string `json:"error_description,omitempty"`
}

func writeOAuthError(w http.ResponseWriter, status int, code, desc string) {
	w.Header().Set("Pragma", "no-cache")
	writeJSON(w, status, oauthError{code, desc})
}

// parseForm reads a size-limited urlencoded body (or the query, for GET).
func parseForm(w http.ResponseWriter, r *http.Request) (url.Values, error) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	if err := r.ParseForm(); err != nil {
		return nil, err
	}
	if r.Method == http.MethodPost {
		return r.PostForm, nil
	}
	return r.Form, nil
}

// single returns a parameter that must appear at most once (RFC 6749 §3.1).
func single(v url.Values, key string) (string, bool) {
	vals := v[key]
	if len(vals) > 1 {
		return "", false
	}
	if len(vals) == 0 {
		return "", true
	}
	return vals[0], true
}

func (s *Server) secureCookies() bool { return strings.HasPrefix(s.cfg().Issuer, "https://") }

func (s *Server) cookiePath() string {
	if p := s.cfg().IssuerPath(); p != "" {
		return p + "/"
	}
	return "/"
}

// cookieName adds the __Host- prefix when the cookies are Secure and site-wide: a browser
// then refuses one set by a sibling subdomain or over plain HTTP, so nobody can plant a
// session or browser cookie from elsewhere.
//
// A realm other than the default one has cookies of its own name, so realms that share a
// host never read each other's (a browser sends the cookies of every path above the page's).
func (s *Server) cookieName(name string) string {
	if id := s.cfg().RealmID(); id != "" && id != config.DefaultRealm {
		name += "-" + id
	}
	if s.secureCookies() && s.cookiePath() == "/" {
		return "__Host-" + name
	}
	return name
}

func (s *Server) setCookie(w http.ResponseWriter, name, value string, maxAge time.Duration) {
	http.SetCookie(w, &http.Cookie{
		Name:     s.cookieName(name),
		Value:    value,
		Path:     s.cookiePath(),
		MaxAge:   int(maxAge.Seconds()),
		HttpOnly: true,
		Secure:   s.secureCookies(),
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) clearCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{Name: s.cookieName(name), Value: "", Path: s.cookiePath(), MaxAge: -1, HttpOnly: true, Secure: s.secureCookies(), SameSite: http.SameSiteLaxMode})
}

func (s *Server) cookieValue(r *http.Request, name string) string {
	c, err := r.Cookie(s.cookieName(name))
	if err != nil {
		return ""
	}
	return c.Value
}

// browserID returns the browser-binding cookie, creating it if needed. Interactions are
// bound to it so that a login started in one browser can't be finished in another.
func (s *Server) browserID(w http.ResponseWriter, r *http.Request) string {
	if v := s.cookieValue(r, cookieBrowser); len(v) >= 32 {
		return v
	}
	v := store.NewSecret()
	s.setCookie(w, cookieBrowser, v, 365*24*time.Hour)
	return v
}

func (s *Server) currentSession(r *http.Request) (*store.Session, *store.User) {
	sess, user, err := s.store.ActiveSession(r.Context(), s.cookieValue(r, cookieSession), s.cfg().Tokens.SessionIdle.D())
	if err != nil {
		return nil, nil
	}
	return sess, user
}

func (s *Server) audit(r *http.Request, e store.AuditEvent) {
	e.IP = ipFrom(r.Context())
	if err := s.store.Audit(r.Context(), &e); err != nil {
		s.log.Error("audit write failed", "err", err)
	}
	s.audited(&e)
	s.log.Info("audit", "event", e.Event, "client", e.ClientID, "user", e.UserID, "resource", e.Resource, "grant", e.GrantID, "ip", e.IP)
}

// uiURL builds a link to a UI page with query parameters.
func (s *Server) uiURL(page string, q url.Values) string {
	u := s.cfg().URL("/ui/" + page)
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	return u
}

// errorPage sends the browser to the UI's error page. The code is one of a fixed set the
// UI knows how to explain; nothing from the request is reflected.
func (s *Server) errorPage(w http.ResponseWriter, r *http.Request, code string) {
	q := url.Values{"code": {code}}
	// An app's ui_locales holds for the error page about its request too.
	if r.Form != nil {
		if l := cleanUILocales(r.Form.Get("ui_locales")); l != "" {
			q.Set("ui_locales", l)
		}
	}
	http.Redirect(w, r, s.uiURL("error", q), http.StatusSeeOther)
}

func (s *Server) Prune(ctx context.Context) error {
	o := store.PruneOptions{DCRIdle: max(90*24*time.Hour, s.cfg().Tokens.RefreshAbsolute.D())}
	if s.cfg().RequireVerifiedEmail() {
		o.UnverifiedAfter = max(s.cfg().Local.LinkTTL.D(), s.cfg().Local.InviteTTL.D()) + 24*time.Hour
	}
	return s.store.Prune(ctx, o)
}

// writeJSONPublic writes JSON without overriding the caller's Cache-Control.
func writeJSONPublic(w http.ResponseWriter, v any) {
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(v)
}
