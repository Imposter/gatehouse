package config

import (
	"reflect"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Imposter/gatehouse/internal/keys"
)

// The shape of the config file, from the Config type: what the console's settings forms are
// made from. Each field has its yaml name and a kind; a list its item's shape, a mapping its
// values', an object its fields. Where the code has a fixed set of values, Enum lists them.

// Field kinds.
const (
	KindString   = "string"
	KindInt      = "int"
	KindFloat    = "float"
	KindBool     = "bool"
	KindDuration = "duration"
	KindList     = "list"
	KindMap      = "map"
	KindObject   = "object"
	// KindAny is a value of no fixed shape (any YAML), or a type that reads YAML its own way.
	KindAny = "any"
)

// Field is one field of the config file.
type Field struct {
	// Name is the yaml key ("" for a list's item or a mapping's value).
	Name string `json:"name,omitempty"`
	Kind string `json:"kind"`
	// Fields are an object's, in the type's order.
	Fields []Field `json:"fields,omitempty"`
	// Item is a list's item.
	Item *Field `json:"item,omitempty"`
	// Value is a mapping's value (its keys are strings).
	Value *Field `json:"value,omitempty"`
	// Enum are the values the code accepts, when it has a fixed set.
	Enum []string `json:"enum,omitempty"`
	// Secret: the value is a secret, shown redacted and not typed in.
	Secret bool `json:"secret,omitempty"`
	// Restart (top level): a change is applied when the server restarts.
	Restart bool `json:"restart,omitempty"`
	// Unset is what a list left out of the file means, where that isn't an empty list
	// (signing.algorithms: all of them): a field added in a form starts from it.
	Unset []string `json:"unset,omitempty"`
	// Options are Enum's values with their words, in the same order.
	Options []Option `json:"options,omitempty"`
	// Doc is the field's entry in the catalogue: its words, default and limits. Absent
	// for a list's item or a mapping's value.
	*Doc
}

// Option is one value a field accepts, with its words.
type Option struct {
	Value string `json:"value"`
	Label string `json:"label"`
	Help  string `json:"help,omitempty"`
}

// options are the values a string field accepts, with their words, when the code has a
// fixed set, by the field's path in the catalogue's form ("signing.algorithms.[]"). Each is
// the set the field's checks accept.
var options = map[string][]Option{
	"local.signup": {
		{"invite", "Invite only", "Only admins create accounts, from the console, the CLI or the admin API."},
		{"domains", "Email domains", "Anyone with a verified address at one of the sign-up domains can create an account. Needs email."},
		{"open", "Open", "Anyone can create an account."},
	},
	"signing.default":       signingOptions(),
	"signing.algorithms.[]": signingOptions(),
	"smtp.tls": {
		{"starttls", "STARTTLS", "Connects in plain text, then upgrades to TLS. Usually port 587."},
		{"tls", "TLS from the start", "Encrypted from the first byte. Usually port 465."},
		{"none", "None", "No encryption: only for a relay on the same machine or a trusted network."},
	},
	"sendgrid.region": {
		{"global", "Global", "api.sendgrid.com."},
		{"eu", "EU", "api.eu.sendgrid.com, for accounts that keep their data in the EU."},
	},
	"captcha.provider": {
		{CaptchaTurnstile, "Cloudflare Turnstile", "Usually no challenge at all."},
		{CaptchaRecaptchaV2, "Google reCAPTCHA v2", "The checkbox, or invisible."},
		{CaptchaRecaptchaV3, "Google reCAPTCHA v3", "A score, with no challenge: requests below the minimum score are refused."},
	},
	"upstreams.[].type": {
		{UpstreamOIDC, "OpenID Connect", "Any OpenID Connect provider: the issuer's discovery document gives the endpoints."},
		{UpstreamOAuth2, "OAuth 2.0", "A plain OAuth 2.0 provider with a user info API: you give the endpoints."},
		{UpstreamSAMLType, "SAML 2.0", "A SAML 2.0 identity provider, set up under saml."},
		{UpstreamAppleType, "Sign in with Apple", "Apple accounts, with the key from your Apple developer account under apple."},
	},
	"upstreams.[].preset": {
		{PresetGoogle, "Google", "A Google Cloud OAuth client."},
		{UpstreamAppleType, "Apple", "Sign in with Apple, with the key from your Apple developer account under apple."},
		{"github", "GitHub", "A GitHub OAuth app."},
		{"gitlab", "GitLab", "GitLab.com, through OpenID Connect."},
		{PresetDiscord, "Discord", "A Discord application."},
		{"facebook", "Facebook", "A Meta app with Facebook Login."},
		{"x", "X", "An X (Twitter) app with OAuth 2.0."},
	},
	"captcha.mode": {
		{"always", "Always", "Every request in the guarded flows needs the captcha."},
		{"after_failures", "After failures", "Only once a network or an email address has failed several times."},
	},
	"captcha.on.[]": {
		{CaptchaSignup, "Sign-up", "Creating an account."},
		{CaptchaPasswordLogin, "Password sign-in", "Signing in with a password."},
		{CaptchaPasswordForgot, "Password reset", "Asking for a password reset email."},
		{CaptchaDeviceCode, "Device code", "Entering the code shown on a TV or CLI."},
		{CaptchaEmailCode, "Email code or link", "Asking for a sign-in code or link by email."},
	},
	"sms.provider": {
		{SMSTwilioVerify, "Twilio Verify", "Twilio makes, sends and checks the code."},
		{SMSTwilio, "Twilio Messaging", "Gatehouse makes and checks the code; Twilio delivers it."},
		{SMSWebhook, "Webhook", "A signed POST to your own service, which sends the message."},
	},
	"clients.[].pkce": {
		{PKCERequired, "Required", "Every authorization request carries a PKCE (S256) challenge."},
		{PKCEOptional, "Optional", "For a confidential app that can't send a challenge. One it does send is still checked."},
	},
	"clients.[].attestation.mode": {
		{AttestationRequired, "Required", "In-app sign-in without a valid attestation goes to the browser."},
		{AttestationReport, "Report only", "Nothing is refused; the audit log says which sign-ins had a valid one."},
	},
	"telemetry.otlp.protocol": {
		{OTLPHTTP, "HTTP (protobuf)", "OTLP over HTTP, usually port 4318."},
		{OTLPGRPC, "gRPC", "OTLP over gRPC, usually port 4317."},
	},
}

// algorithmHelp says what each signing algorithm is.
var algorithmHelp = map[string]string{
	"ES256": "ECDSA with P-256 and SHA-256. Small, fast, widely supported.",
	"ES384": "ECDSA with P-384 and SHA-384.",
	"ES512": "ECDSA with P-521 and SHA-512.",
	"EdDSA": "Ed25519. Fast, but not every client supports it.",
	"RS256": "RSA with SHA-256. The one every OIDC client supports.",
	"RS384": "RSA with SHA-384.",
	"RS512": "RSA with SHA-512.",
	"PS256": "RSA-PSS with SHA-256.",
	"PS384": "RSA-PSS with SHA-384.",
	"PS512": "RSA-PSS with SHA-512.",
}

func signingOptions() []Option {
	var out []Option
	for _, a := range keys.Supported {
		out = append(out, Option{Value: string(a), Label: string(a), Help: algorithmHelp[string(a)]})
	}
	return out
}

// Options are the values of every field with a fixed set, by path.
func Options() map[string][]Option { return options }

// unsetLists are what a list left out means, by path, where it isn't nothing.
var unsetLists = map[string][]string{
	"signing.algorithms": values(signingOptions()),
}

func values(opts []Option) []string {
	var out []string
	for _, o := range opts {
		out = append(out, o.Value)
	}
	return out
}

var (
	durationType    = reflect.TypeFor[Duration]()
	timeDuration    = reflect.TypeFor[time.Duration]()
	unmarshalerType = reflect.TypeFor[yaml.Unmarshaler]()
)

// Schema is the shape of every top-level setting, in the order of SettingKeys. secret says
// whether a key's value is a secret.
func Schema(secret func(key string) bool) []Field { return SchemaFrom(Catalog(), secret) }

// SchemaFrom is Schema with each field's words from docs (by catalogue path), for a
// catalogue that isn't the one built in (go generate's, as it makes it).
func SchemaFrom(docs map[string]Doc, secret func(key string) bool) []Field {
	var out []Field
	for _, f := range objectFields(reflect.TypeFor[Config](), "", secret, docs, nil) {
		f.Restart = slices.Contains(RestartKeys, f.Name)
		out = append(out, f)
	}
	return out
}

// objectFields are a struct's yaml fields (an ,inline struct's in its place).
func objectFields(t reflect.Type, path string, secret func(string) bool, docs map[string]Doc, seen []reflect.Type) []Field {
	var out []Field
	for i := range t.NumField() {
		sf := t.Field(i)
		if !sf.IsExported() {
			continue
		}
		name, opts, _ := strings.Cut(sf.Tag.Get("yaml"), ",")
		if name == "-" {
			continue
		}
		if slices.Contains(strings.Split(opts, ","), "inline") {
			ft := sf.Type
			for ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			if ft.Kind() == reflect.Struct {
				out = append(out, objectFields(ft, path, secret, docs, seen)...)
			}
			continue
		}
		if name == "" {
			name = strings.ToLower(sf.Name) // yaml.v3's default key
		}
		p := name
		if path != "" {
			p = path + "." + name
		}
		f := shape(sf.Type, p, secret, docs, seen)
		f.Name = name
		f.Secret = secret != nil && secret(name)
		if d, ok := docs[p]; ok {
			f.Doc = &d
		}
		out = append(out, f)
	}
	return out
}

// shape is the field of a type, at path (the catalogue's form).
func shape(t reflect.Type, path string, secret func(string) bool, docs map[string]Doc, seen []reflect.Type) Field {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch {
	case t == durationType || t == timeDuration:
		return Field{Kind: KindDuration}
	case reflect.PointerTo(t).Implements(unmarshalerType) || t.Implements(unmarshalerType):
		return Field{Kind: KindAny}
	}
	switch t.Kind() {
	case reflect.String:
		opts := slices.Clone(options[path])
		return Field{Kind: KindString, Enum: values(opts), Options: opts}
	case reflect.Bool:
		return Field{Kind: KindBool}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return Field{Kind: KindInt}
	case reflect.Float32, reflect.Float64:
		return Field{Kind: KindFloat}
	case reflect.Slice, reflect.Array:
		item := shape(t.Elem(), path+".[]", secret, docs, seen)
		return Field{Kind: KindList, Item: &item, Unset: slices.Clone(unsetLists[path])}
	case reflect.Map:
		if t.Key().Kind() != reflect.String {
			return Field{Kind: KindAny}
		}
		v := shape(t.Elem(), path+".*", secret, docs, seen)
		return Field{Kind: KindMap, Value: &v}
	case reflect.Struct:
		if slices.Contains(seen, t) { // a type within itself
			return Field{Kind: KindAny}
		}
		return Field{Kind: KindObject, Fields: objectFields(t, path, secret, docs, append(seen, t))}
	}
	return Field{Kind: KindAny}
}
