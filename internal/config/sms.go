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
	Provider string `yaml:"provider"`
	// SecondFactor offers a verified phone number as a second step. Default true; false
	// only verifies numbers.
	SecondFactor *bool `yaml:"second_factor"`
	// AllowedPrefixes are the E.164 prefixes numbers may start with: country calling codes
	// ("+1", "+44") or longer ("+1415"). Required: there is no "everywhere".
	AllowedPrefixes []string `yaml:"allowed_prefixes"`
	// BlockedPrefixes are refused even under an allowed prefix (premium ranges, say).
	BlockedPrefixes []string `yaml:"blocked_prefixes"`
	// CodeTTL is how long a code works. Default 5m, between 1m and 15m.
	CodeTTL Duration `yaml:"code_ttl"`
	// CodeLength is the number of digits (twilio_verify picks its own). Default 6, 6 to 8.
	CodeLength int       `yaml:"code_length"`
	Limits     SMSLimits `yaml:"limits"`
	Twilio     Twilio    `yaml:"twilio"`
	Webhook    SMSHook   `yaml:"webhook"`
	// Timeout bounds one call to the provider. Default 10s.
	Timeout Duration `yaml:"timeout"`
}

// SMSLimits cap messages. With Redis they are shared by every instance.
type SMSLimits struct {
	PerNumberPerHour  int `yaml:"per_number_per_hour"`  // default 3
	PerNumberPerDay   int `yaml:"per_number_per_day"`   // default 10
	PerAccountPerDay  int `yaml:"per_account_per_day"`  // default 10
	PerNetworkPerHour int `yaml:"per_network_per_hour"` // default 10
	// DailyCap is the most messages the realm sends in a day, whoever they are for: the
	// ceiling on what a fraud run can cost. Default 500.
	DailyCap int `yaml:"daily_cap"`
}

// Twilio is the account for twilio and twilio_verify.
type Twilio struct {
	AccountSID    string `yaml:"account_sid"`
	AuthToken     string `yaml:"auth_token"`
	AuthTokenFile string `yaml:"auth_token_file"`
	// VerifyServiceSID is the Verify service (twilio_verify).
	VerifyServiceSID string `yaml:"verify_service_sid"`
	// From or MessagingServiceSID sends the messages (twilio).
	From                string `yaml:"from"`
	MessagingServiceSID string `yaml:"messaging_service_sid"`
}

// SMSHook posts each message as JSON to URL, signed with an HMAC of the secret.
type SMSHook struct {
	URL        string `yaml:"url"`
	Secret     string `yaml:"secret"`
	SecretFile string `yaml:"secret_file"`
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
		if !twilioSIDRe.MatchString(t.AccountSID) || t.AuthToken == "" {
			return errors.New("sms.twilio needs account_sid (AC...) and auth_token (or auth_token_file)")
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
