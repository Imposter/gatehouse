package server

import (
	"net/http"
	"slices"
	"strings"

	"github.com/Imposter/gatehouse/internal/config"
)

// The console's features: what is on for the realm, worked out from its configuration,
// with the setting that controls each. A feature that one field turns on and off can be
// switched from the console (the change goes through the settings API, as a diff of the
// file); the others link to their setting.

// featureToggle is the change that switches a feature: the field at Path (from the top,
// starting with Key) set to the YAML value On or Off. Options, for a small enum, are the
// values the field may take; On and Off are then two of them.
type featureToggle struct {
	Key     string   `json:"key"`
	Path    string   `json:"path"`
	On      string   `json:"on"`
	Off     string   `json:"off"`
	Options []string `json:"options,omitempty"`
}

// featureRequirement is something a feature needs that the validator checks: ID names it
// ("email", "local", "email_sign_in", "signup", "sms", "sms_text", "lockout", "otlp", "cimd_hosts", "terms", "console"), Key is the setting
// that provides it, Met whether the realm has it now.
type featureRequirement struct {
	ID  string `json:"id"`
	Key string `json:"key"`
	Met bool   `json:"met"`
}

// featureView is one feature of the realm.
type featureView struct {
	ID string `json:"id"`
	// Group: sign_in, security, protocols, integrations or operations.
	Group string `json:"group"`
	On    bool   `json:"on"`
	// Key is the top-level setting that controls it, Path the field (from the top).
	Key  string `json:"key"`
	Path string `json:"path"`
	// Value is the field's value, for a feature that is a small enum (local.signup).
	Value string `json:"value,omitempty"`
	// Toggle is set where switching one field is a valid change; otherwise the feature is
	// changed on its setting.
	Toggle   *featureToggle       `json:"toggle,omitempty"`
	Requires []featureRequirement `json:"requires,omitempty"`
}

type featuresResponse struct {
	Realm    string        `json:"realm"`
	Features []featureView `json:"features"`
}

// requirement is a check of something features need.
type requirement struct {
	key string
	met func(c *config.Config) bool
}

var requirements = map[string]requirement{
	"email": {"smtp", (*config.Config).MailEnabled},
	"local": {"local", (*config.Config).LocalEnabled},
	"sms":   {"sms", (*config.Config).SMSEnabled},
	// email_sign_in: emailed codes or links; signup: people may sign up by themselves.
	"email_sign_in": {"local", (*config.Config).EmailSignIn},
	"signup":        {"local", func(c *config.Config) bool { return c.Local.Signup != config.SignupInvite }},
	// sms_text: a provider that sends Gatehouse's own text (Twilio Verify sends only codes).
	"sms_text":   {"sms", func(c *config.Config) bool { return c.SMSEnabled() && c.SMS.Provider != config.SMSTwilioVerify }},
	"lockout":    {"lockout", func(c *config.Config) bool { return c.Lockout.Enabled() }},
	"otlp":       {"telemetry", func(c *config.Config) bool { return c.Telemetry.OTLP.Endpoint != "" }},
	"cimd_hosts": {"cimd", func(c *config.Config) bool { return len(c.CIMD.AllowedHosts) > 0 }},
	"terms":      {"terms", func(c *config.Config) bool { return c.Terms.Version != "" && c.Terms.URL != "" }},
	"console":    {"admin", func(c *config.Config) bool { return c.Console() != nil }},
}

// featureDef is how a feature is read from the configuration. The setting key is the
// path's first step.
type featureDef struct {
	id, group, path string
	on              func(c *config.Config) bool
	// value is the field's value, for an enum (options).
	value   func(c *config.Config) string
	options []string
	// toggle: the field is a bool that switches the feature (or, with options, on and off
	// are the values that mean on and off).
	toggle            bool
	onValue, offValue string
	// key overrides the setting key (a feature read from several settings).
	key      func(c *config.Config) string
	requires []string
}

func (f featureDef) settingKey(c *config.Config) string {
	if f.key != nil {
		return f.key(c)
	}
	k, _, _ := strings.Cut(f.path, ".")
	return k
}

func anyClient(grant string) func(c *config.Config) bool {
	return func(c *config.Config) bool {
		return slices.ContainsFunc(c.Clients, func(cl *config.Client) bool { return cl.AllowsGrant(grant) })
	}
}

// features are every feature the console shows, by group.
var features = []featureDef{
	// Sign-in.
	{id: "local_accounts", group: "sign_in", path: "local.enabled", toggle: true, on: (*config.Config).LocalEnabled},
	{id: "signup", group: "sign_in", path: "local.signup", toggle: true, onValue: config.SignupOpen, offValue: config.SignupInvite,
		options: []string{config.SignupInvite, config.SignupDomains, config.SignupOpen},
		on:      func(c *config.Config) bool { return c.LocalEnabled() && c.Local.Signup != config.SignupInvite },
		value:   func(c *config.Config) string { return c.Local.Signup }, requires: []string{"local"}},
	{id: "passkeys", group: "sign_in", path: "passkeys.enabled", toggle: true, on: (*config.Config).PasskeysEnabled},
	{id: "email_code", group: "sign_in", path: "local.email_code.enabled", toggle: true,
		on: func(c *config.Config) bool { return c.LocalEnabled() && c.Local.EmailCode.Enabled }, requires: []string{"email", "local"}},
	{id: "magic_link", group: "sign_in", path: "local.magic_link.enabled", toggle: true,
		on: func(c *config.Config) bool { return c.LocalEnabled() && c.Local.MagicLink.Enabled }, requires: []string{"email", "local"}},
	{id: "email_code_signup", group: "sign_in", path: "local.email_code.signup", toggle: true,
		on: (*config.Config).EmailSignup, requires: []string{"email", "local", "email_sign_in", "signup"}},
	{id: "verified_email", group: "sign_in", path: "local.require_verified_email", toggle: true,
		on: (*config.Config).RequireVerifiedEmail, requires: []string{"email"}},
	{id: "upstreams", group: "sign_in", path: "upstreams", on: func(c *config.Config) bool { return len(c.Upstreams) > 0 }},
	{id: "account_link", group: "sign_in", path: "account.allow_link", toggle: true,
		on: func(c *config.Config) bool { return *c.Account.AllowLink }},
	{id: "account_delete", group: "sign_in", path: "account.allow_delete", toggle: true,
		on: func(c *config.Config) bool { return *c.Account.AllowDelete }},

	// Security.
	{id: "mfa_policy", group: "security", path: "mfa.required_for", on: func(c *config.Config) bool { return c.MFA.RequiredFor != nil }},
	{id: "email_second_factor", group: "security", path: "local.email_code.second_factor", toggle: true,
		on: (*config.Config).EmailSecondFactor, requires: []string{"email", "local"}},
	{id: "sms", group: "security", path: "sms.provider", on: (*config.Config).SMSEnabled},
	{id: "sms_second_factor", group: "security", path: "sms.second_factor", toggle: true,
		on: (*config.Config).SMSSecondFactor, requires: []string{"sms"}},
	{id: "captcha", group: "security", path: "captcha.provider", on: func(c *config.Config) bool { return c.Captcha.Enabled() }},
	{id: "lockout", group: "security", path: "lockout.max_failures", on: func(c *config.Config) bool { return c.Lockout.Enabled() }},
	{id: "common_passwords", group: "security", path: "passwords.common_list", toggle: true,
		on: func(c *config.Config) bool { return c.Passwords.UseCommonList() }},
	{id: "context_words", group: "security", path: "passwords.context_words", toggle: true,
		on: func(c *config.Config) bool { return c.Passwords.UseContextWords() }},
	{id: "breach_check", group: "security", path: "passwords.breach_check.enabled", toggle: true,
		on: func(c *config.Config) bool { return c.Passwords.BreachCheck.Enabled }},
	{id: "wrong_password_notify", group: "security", path: "passwords.wrong_password.notify_user", toggle: true,
		on: func(c *config.Config) bool { return c.Passwords.WrongPassword.NotifyUser }},
	{id: "wrong_password_sms", group: "security", path: "passwords.wrong_password.notify_sms", toggle: true,
		on: func(c *config.Config) bool { return c.Passwords.WrongPassword.NotifySMS }, requires: []string{"sms_text"}},
	{id: "lockout_sms", group: "security", path: "lockout.notify_sms", toggle: true,
		on: func(c *config.Config) bool { return c.Lockout.NotifySMS }, requires: []string{"sms_text", "lockout"}},
	{id: "terms", group: "security", path: "terms.required", toggle: true, on: (*config.Config).TermsRequired, requires: []string{"terms"}},
	// Changing who reaches the console from the console could lock its admins out: these
	// are changed on the setting.
	{id: "console_mfa", group: "security", path: "admin.console.require_mfa",
		on: func(c *config.Config) bool { return c.Console() != nil && c.Console().MFARequired() }, requires: []string{"console"}},
	{id: "impersonation", group: "security", path: "admin.console.impersonation",
		on: func(c *config.Config) bool { return c.Console() != nil && c.Console().Impersonation != nil }, requires: []string{"console"}},

	// Protocols.
	{id: "par_required", group: "protocols", path: "par.required", toggle: true, on: func(c *config.Config) bool { return c.PAR.Required }},
	{id: "dpop_nonce", group: "protocols", path: "dpop.require_nonce", toggle: true, on: func(c *config.Config) bool { return c.DPoP.RequireNonce }},
	{id: "dcr", group: "protocols", path: "dcr.enabled", toggle: true, on: func(c *config.Config) bool { return c.DCR.Enabled }},
	{id: "cimd", group: "protocols", path: "cimd.enabled", toggle: true,
		on: func(c *config.Config) bool { return *c.CIMD.Enabled }, requires: []string{"cimd_hosts"}},
	{id: "device_flow", group: "protocols", path: "clients", on: anyClient(config.GrantDeviceCode)},
	{id: "ciba", group: "protocols", path: "clients", on: anyClient(config.GrantCIBA)},
	{id: "token_exchange", group: "protocols", path: "clients", on: anyClient(config.GrantTokenExchange)},
	{id: "organizations", group: "protocols", path: "organizations.enabled", toggle: true,
		on: func(c *config.Config) bool { return c.Organizations.Enabled }},
	{id: "saml_idp", group: "protocols", path: "saml.idp.enabled", toggle: true, on: (*config.Config).SAMLIdPEnabled},
	{id: "acr", group: "protocols", path: "acr.levels", on: func(c *config.Config) bool { return len(c.ACR.Levels) > 0 }},

	// Integrations.
	{id: "email", group: "integrations", path: "smtp", on: (*config.Config).MailEnabled, key: mailKey},
	{id: "ldap", group: "integrations", path: "ldap", on: func(c *config.Config) bool { return len(c.LDAP) > 0 }},
	{id: "scim", group: "integrations", path: "scim.clients", on: (*config.Config).SCIMEnabled},
	{id: "webhooks", group: "integrations", path: "webhooks", on: func(c *config.Config) bool { return len(c.Webhooks) > 0 }},

	// Operations.
	{id: "runtime_config", group: "operations", path: "admin.runtime_config", toggle: true, on: (*config.Config).RuntimeEnabled},
	{id: "redis", group: "operations", path: "redis.url", on: func(c *config.Config) bool { return c.Redis.Enabled() }},
	{id: "metrics", group: "operations", path: "metrics.listen", on: func(c *config.Config) bool { return c.Metrics.Enabled() }},
	{id: "otlp_metrics", group: "operations", path: "telemetry.metrics.enabled", toggle: true,
		on: func(c *config.Config) bool { return c.Telemetry.MetricsPushed() }, requires: []string{"otlp"}},
	{id: "traces", group: "operations", path: "telemetry.traces.enabled", toggle: true,
		on: func(c *config.Config) bool { return c.Telemetry.TracesEnabled() }, requires: []string{"otlp"}},
	{id: "mtls", group: "operations", path: "mtls.client_cert_header", on: func(c *config.Config) bool { return c.MTLS.Enabled() }},
}

// mailKey is the setting the realm sends email with (smtp when none is set).
func mailKey(c *config.Config) string {
	switch {
	case c.SendGrid.Enabled():
		return "sendgrid"
	case c.TwilioEmail.Enabled():
		return "twilio_email"
	}
	return "smtp"
}

// featureList works the features out from a configuration: the realm's own settings
// (base), and clients from cfg (with those defined at run time).
func featureList(base, cfg *config.Config) []featureView {
	out := make([]featureView, 0, len(features))
	for _, f := range features {
		c := base
		if f.path == "clients" {
			c = cfg
		}
		v := featureView{ID: f.id, Group: f.group, On: f.on(c), Key: f.settingKey(base), Path: f.path}
		if v.Key != strings.SplitN(f.path, ".", 2)[0] {
			v.Path = v.Key
		}
		if f.value != nil {
			v.Value = f.value(c)
		}
		if f.toggle {
			t := &featureToggle{Key: v.Key, Path: f.path, On: "true", Off: "false", Options: f.options}
			if f.onValue != "" {
				t.On, t.Off = f.onValue, f.offValue
			}
			v.Toggle = t
		}
		for _, r := range f.requires {
			q := requirements[r]
			v.Requires = append(v.Requires, featureRequirement{ID: r, Key: q.key, Met: q.met(base)})
		}
		out = append(out, v)
	}
	return out
}

// adminFeatures answers the features view.
func (s *Server) adminFeatures(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, featuresResponse{Realm: s.Realm(), Features: featureList(s.base, s.cfg())})
}
