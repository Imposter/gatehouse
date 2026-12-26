package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// SMS providers.
const (
	SMSTwilioVerify = "twilio_verify" // Twilio Verify: Twilio makes, sends and checks the code
	SMSTwilio       = "twilio"        // Twilio Programmable Messaging: Gatehouse's code, Twilio's delivery
	SMSWebhook      = "webhook"       // a signed POST to your own service, which sends the message
)

// SMS sends one-time codes by text message: as a second factor, and to verify the phone
// number people add on the account page. Off unless provider is set.
//
// NIST SP 800-63B treats codes over the phone network as a restricted authenticator (SIM
// swaps, number porting, interception), so it is never on by default; an authenticator app
// or a passkey is the better second step. Every message costs money and invites toll fraud
// ("SMS pumping"), so allowed_prefixes is required and messages are capped per number, per
// account, per network and per realm per day.
type SMS struct {
	// SMS provider: `twilio_verify` (Twilio makes, sends and checks the code), `twilio`
	// (Gatehouse's code, sent by Twilio) or `webhook` (a signed POST to your own service).
	// Empty turns text messages off.
	Provider string `yaml:"provider" docs:"configuration.md#sms"`
	// SMS as a second factor: Offers a verified phone number as a second sign-in step. Set
	// false to only verify the numbers people add on the account page.
	SecondFactor *bool `yaml:"second_factor" default:"true"`
	// Allowed prefixes: The E.164 prefixes phone numbers may start with: country calling
	// codes such as +1 and +44, or longer ones such as +1415. Required: there is no
	// "everywhere".
	AllowedPrefixes []string `yaml:"allowed_prefixes" docs:"security.md#text-messages"`
	// Blocked prefixes: Prefixes refused even under an allowed one, such as premium-rate
	// ranges.
	BlockedPrefixes []string `yaml:"blocked_prefixes"`
	// Code lifetime: How long a texted code works.
	CodeTTL Duration `yaml:"code_ttl" default:"5m" min:"1m" max:"15m"`
	// Code length: How many digits a texted code has. Twilio Verify picks its own.
	CodeLength int `yaml:"code_length" default:"6" min:"6" max:"8" unit:"digits"`
	// Message limits: Caps on how many text messages are sent, against cost and toll fraud.
	// With Redis they are shared by every instance.
	Limits SMSLimits `yaml:"limits"`
	// Twilio account: The Twilio account for the twilio and twilio_verify providers.
	Twilio Twilio `yaml:"twilio"`
	// SMS webhook: Your own service that sends the messages, for the webhook provider.
	Webhook SMSHook `yaml:"webhook"`
	// Provider timeout: How long one call to the provider may take.
	Timeout Duration `yaml:"timeout" default:"10s" advanced:"true"`
}

// SMSLimits cap messages. With Redis they are shared by every instance.
type SMSLimits struct {
	// Per number per hour: The most messages one phone number is sent in an hour.
	PerNumberPerHour int `yaml:"per_number_per_hour" default:"3" min:"1" unit:"messages"`
	// Per number per day: The most messages one phone number is sent in a day.
	PerNumberPerDay int `yaml:"per_number_per_day" default:"10" min:"1" unit:"messages"`
	// Per account per day: The most messages sent for one account in a day.
	PerAccountPerDay int `yaml:"per_account_per_day" default:"10" min:"1" unit:"messages"`
	// Per network per hour: The most messages sent in an hour at the request of one client
	// network (an IPv4 address, or an IPv6 /64).
	PerNetworkPerHour int `yaml:"per_network_per_hour" default:"10" min:"1" unit:"messages"`
	// Daily cap: The most messages the realm sends in a day, whoever they are for: the
	// ceiling on what a fraud run can cost.
	DailyCap int `yaml:"daily_cap" default:"500" min:"1" unit:"messages"`
}

// Twilio is the account for twilio and twilio_verify.
type Twilio struct {
	// Account SID: The Twilio account's SID, which starts with AC.
	AccountSID string `yaml:"account_sid"`
	// API key SID: A Twilio API key (SK...) to sign in with instead of the auth token.
	// Recommended: a restricted key can only send messages, and revoking it leaves the
	// account and every other app untouched. Set it with api_key_secret, or set auth_token.
	APIKeySID string `yaml:"api_key_sid" file:"api_key_sid_file"`
	// API key SID file: A file holding the API key SID, instead of api_key_sid.
	APIKeySIDFile string `yaml:"api_key_sid_file" example:"/run/secrets/twilio-sms-sid"`
	// API key secret: The API key's secret. Set it or api_key_secret_file.
	APIKeySecret string `yaml:"api_key_secret" file:"api_key_secret_file"`
	// API key secret file: A file holding the API key secret, instead of api_key_secret.
	APIKeySecretFile string `yaml:"api_key_secret_file" example:"/run/secrets/twilio-sms-secret"`
	// Auth token: The Twilio account's auth token, which can do anything on the account.
	// Prefer api_key_sid and api_key_secret. Set it or auth_token_file.
	AuthToken string `yaml:"auth_token" file:"auth_token_file"`
	// Auth token file: A file holding the Twilio auth token, instead of auth_token.
	AuthTokenFile string `yaml:"auth_token_file" example:"/run/secrets/twilio"`
	// Verify service SID: The Twilio Verify service that sends and checks the codes, which
	// starts with VA. Required for twilio_verify.
	VerifyServiceSID string `yaml:"verify_service_sid"`
	// Sender number: The E.164 number messages are sent from, for twilio. Set it or
	// messaging_service_sid.
	From string `yaml:"from" example:"+14155550100"`
	// Messaging service SID: The Twilio Messaging Service that sends the messages, for
	// twilio, instead of from.
	MessagingServiceSID string `yaml:"messaging_service_sid"`
}

// SMSHook posts each message as JSON to URL, signed with an HMAC of the secret.
type SMSHook struct {
	// Webhook URL: Where each message is posted as signed JSON. Must be https (http only to
	// localhost).
	URL string `yaml:"url" example:"https://sms.example.com/send"`
	// Webhook secret: The key each request is signed with (HMAC-SHA256), at least 32
	// characters. Set it or secret_file.
	Secret string `yaml:"secret" file:"secret_file"`
	// Webhook secret file: A file holding the webhook secret, instead of secret.
	SecretFile string `yaml:"secret_file" example:"/run/secrets/sms-webhook"`
}

// SMSEnabled reports whether text messages are configured.
func (c *Config) SMSEnabled() bool { return c.SMS.Provider != "" }

// SMSSecondFactor reports whether a verified phone number is a second factor.
func (c *Config) SMSSecondFactor() bool {
	return c.SMSEnabled() && (c.SMS.SecondFactor == nil || *c.SMS.SecondFactor)
}

// PhoneAllowed reports whether a number may be sent messages: under an allowed prefix and
// under no blocked one.
func (s *SMS) PhoneAllowed(phone string) bool {
	ok := false
	for _, p := range s.AllowedPrefixes {
		ok = ok || strings.HasPrefix(phone, p)
	}
	for _, p := range s.BlockedPrefixes {
		if strings.HasPrefix(phone, p) {
			return false
		}
	}
	return ok
}

// E164 matches a phone number in E.164 form: "+", a country code, at most 15 digits.
var E164 = regexp.MustCompile(`^\+[1-9][0-9]{6,14}$`)

var phonePrefixRe = regexp.MustCompile(`^\+[1-9][0-9]{0,14}$`)

var twilioSIDRe = regexp.MustCompile(`^[A-Z]{2}[0-9a-f]{32}$`)

func (c *Config) finishSMS(baseDir string) error {
	m := &c.SMS
	if m.Provider == "" {
		if len(m.AllowedPrefixes) > 0 || m.Twilio.AccountSID != "" || m.Webhook.URL != "" {
			return errors.New("sms: set provider (twilio_verify, twilio or webhook)")
		}
		return nil
	}
	if len(m.AllowedPrefixes) == 0 {
		return errors.New(`sms.allowed_prefixes is required: the country calling codes to send to, e.g. ["+1", "+44"]`)
	}
	for _, p := range append(append([]string{}, m.AllowedPrefixes...), m.BlockedPrefixes...) {
		if !phonePrefixRe.MatchString(p) {
			return fmt.Errorf("sms: %q is not a phone number prefix like +1 or +44", p)
		}
	}
	if m.CodeTTL == 0 {
		m.CodeTTL = Duration(5 * time.Minute)
	}
	if m.CodeTTL.D() < time.Minute || m.CodeTTL.D() > 15*time.Minute {
		return errors.New("sms.code_ttl must be between 1m and 15m")
	}
	if m.CodeLength == 0 {
		m.CodeLength = 6
	}
	if m.CodeLength < 6 || m.CodeLength > 8 {
		return errors.New("sms.code_length must be between 6 and 8")
	}
	if m.Timeout == 0 {
		m.Timeout = Duration(10 * time.Second)
	}
	l := &m.Limits
	for _, d := range []struct {
		v   *int
		def int
	}{{&l.PerNumberPerHour, 3}, {&l.PerNumberPerDay, 10}, {&l.PerAccountPerDay, 10}, {&l.PerNetworkPerHour, 10}, {&l.DailyCap, 500}} {
		if *d.v == 0 {
			*d.v = d.def
		}
		if *d.v < 1 {
			return errors.New("sms.limits must be at least 1")
		}
	}
	switch m.Provider {
	case SMSTwilioVerify, SMSTwilio:
		t := &m.Twilio
		if t.AuthToken != "" && t.AuthTokenFile != "" {
			return errors.New("sms.twilio: set auth_token or auth_token_file, not both")
		}
		if t.AuthTokenFile != "" {
			s, err := readSecretFile(baseDir, t.AuthTokenFile)
			if err != nil {
				return fmt.Errorf("sms.twilio.auth_token_file: %w", err)
			}
			t.AuthToken = s
		}
		if t.APIKeySID != "" && t.APIKeySIDFile != "" {
			return errors.New("sms.twilio: set api_key_sid or api_key_sid_file, not both")
		}
		if t.APIKeySIDFile != "" {
			s, err := readSecretFile(baseDir, t.APIKeySIDFile)
			if err != nil {
				return fmt.Errorf("sms.twilio.api_key_sid_file: %w", err)
			}
			t.APIKeySID = s
		}
		if t.APIKeySecret != "" && t.APIKeySecretFile != "" {
			return errors.New("sms.twilio: set api_key_secret or api_key_secret_file, not both")
		}
		if t.APIKeySecretFile != "" {
			s, err := readSecretFile(baseDir, t.APIKeySecretFile)
			if err != nil {
				return fmt.Errorf("sms.twilio.api_key_secret_file: %w", err)
			}
			t.APIKeySecret = s
		}
		if !twilioSIDRe.MatchString(t.AccountSID) || !strings.HasPrefix(t.AccountSID, "AC") {
			return errors.New("sms.twilio.account_sid must be the account SID (AC...)")
		}
		apiKey := t.APIKeySID != "" || t.APIKeySecret != ""
		switch {
		case apiKey && t.AuthToken != "":
			return errors.New("sms.twilio: set api_key_sid and api_key_secret, or auth_token, not both")
		case apiKey:
			if !twilioSIDRe.MatchString(t.APIKeySID) || !strings.HasPrefix(t.APIKeySID, "SK") {
				return errors.New("sms.twilio.api_key_sid must be an API key SID (SK...)")
			}
			if t.APIKeySecret == "" || strings.ContainsAny(t.APIKeySecret, " \r\n") {
				return errors.New("sms.twilio.api_key_secret is empty or not a single token")
			}
		case t.AuthToken == "":
			return errors.New("sms.twilio needs api_key_sid (or api_key_sid_file) and api_key_secret (or api_key_secret_file), or auth_token (or auth_token_file)")
		}
		if m.Provider == SMSTwilioVerify {
			if !twilioSIDRe.MatchString(t.VerifyServiceSID) {
				return errors.New("sms.twilio.verify_service_sid (VA...) is required for twilio_verify")
			}
		} else {
			if (t.From == "") == (t.MessagingServiceSID == "") {
				return errors.New("sms.twilio: set from or messaging_service_sid (one of them)")
			}
			if t.From != "" && !E164.MatchString(t.From) {
				return errors.New("sms.twilio.from must be an E.164 number like +14155550100")
			}
		}
	case SMSWebhook:
		h := &m.Webhook
		if h.Secret != "" && h.SecretFile != "" {
			return errors.New("sms.webhook: set secret or secret_file, not both")
		}
		if h.SecretFile != "" {
			s, err := readSecretFile(baseDir, h.SecretFile)
			if err != nil {
				return fmt.Errorf("sms.webhook.secret_file: %w", err)
			}
			h.Secret = s
		}
		if len(h.Secret) < 32 {
			return errors.New("sms.webhook.secret (or secret_file) is required, at least 32 characters")
		}
		u, err := url.Parse(h.URL)
		if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "https" && !(u.Scheme == "http" && loopbackHost(u.Hostname()))) {
			return errors.New("sms.webhook.url must be an https URL (http only to localhost)")
		}
	default:
		return fmt.Errorf("sms.provider must be twilio_verify, twilio or webhook, not %q", m.Provider)
	}
	return nil
}

func loopbackHost(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
