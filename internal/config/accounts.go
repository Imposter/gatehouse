package config

import (
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/url"
	"slices"
	"strings"
	"time"
)

func (c *Config) LocalEnabled() bool    { return c.Local.Enabled == nil || *c.Local.Enabled }
func (c *Config) PasskeysEnabled() bool { return c.Passkeys.Enabled == nil || *c.Passkeys.Enabled }

// Who may sign up (local.signup).
const (
	SignupInvite  = "invite"
	SignupDomains = "domains"
	SignupOpen    = "open"
)

// SignupAllowed reports whether someone may create an account for this email.
func (c *Config) SignupAllowed(email string) bool {
	if !c.LocalEnabled() {
		return false
	}
	switch c.Local.Signup {
	case SignupOpen:
		return true
	case SignupDomains:
		at := strings.LastIndexByte(email, '@')
		return at > 0 && slices.Contains(c.Local.SignupDomains, strings.ToLower(email[at+1:]))
	}
	return false
}

// RequireVerifiedEmail: password sign-in waits for the address to be verified.
func (c *Config) RequireVerifiedEmail() bool {
	if c.Local.RequireVerifiedEmail != nil {
		return *c.Local.RequireVerifiedEmail
	}
	return c.MailEnabled()
}

func (c *Config) finishAccounts(baseDir string) error {
	boolDefault(&c.Local.Enabled, true)
	boolDefault(&c.Passkeys.Enabled, true)
	boolDefault(&c.Account.AllowDelete, true)
	boolDefault(&c.Account.AllowLink, true)
	def(&c.Local.Signup, SignupInvite)
	switch c.Local.Signup {
	case SignupInvite, SignupOpen:
	case SignupDomains:
		if len(c.Local.SignupDomains) == 0 {
			return errors.New("local.signup is domains: list local.signup_domains")
		}
		if !c.MailEnabled() {
			return errors.New("local.signup is domains: configure email (smtp, sendgrid or twilio_email), since the address must be verified by email")
		}
	default:
		return fmt.Errorf("local.signup must be invite, domains or open, not %q", c.Local.Signup)
	}
	c.Local.SignupDomains = lowerAll(c.Local.SignupDomains)
	if c.Local.RequireVerifiedEmail != nil && *c.Local.RequireVerifiedEmail && !c.MailEnabled() {
		return errors.New("local.require_verified_email needs email (smtp, sendgrid or twilio_email)")
	}
	def(&c.Local.PasswordMinLength, 10)
	if c.Local.PasswordMinLength < 8 {
		return errors.New("local.password_min_length must be at least 8")
	}
	def(&c.Local.MaxFailedLogins, 5)
	def(&c.Local.Lockout, Duration(15*time.Minute))
	def(&c.Local.LinkTTL, Duration(24*time.Hour))
	def(&c.Local.ResetTTL, Duration(time.Hour))
	def(&c.Local.InviteTTL, Duration(7*24*time.Hour))
	def(&c.Account.ReauthWindow, Duration(10*time.Minute))

	iu, _ := url.Parse(c.Issuer)
	def(&c.Passkeys.RPID, iu.Hostname())
	def(&c.Passkeys.RPName, "Gatehouse")
	if c.PasskeysEnabled() && net.ParseIP(c.Passkeys.RPID) != nil {
		return errors.New("passkeys need the issuer to be a domain name, not an IP address (use localhost for local testing, or set passkeys.enabled: false)")
	}
	if h := iu.Hostname(); h != c.Passkeys.RPID && !strings.HasSuffix(h, "."+c.Passkeys.RPID) {
		return fmt.Errorf("passkeys.rp_id %q must be the issuer's host or a parent domain of it", c.Passkeys.RPID)
	}

	if c.SMTP.Enabled() {
		def(&c.SMTP.TLS, "starttls")
		switch c.SMTP.TLS {
		case "starttls":
			def(&c.SMTP.Port, 587)
		case "tls":
			def(&c.SMTP.Port, 465)
		case "none":
			def(&c.SMTP.Port, 25)
		default:
			return fmt.Errorf("smtp.tls must be starttls, tls or none")
		}
		if _, err := mail.ParseAddress(c.SMTP.From); err != nil {
			return fmt.Errorf("smtp.from: %w", err)
		}
		if c.SMTP.PasswordFile != "" {
			p, err := readSecretFile(baseDir, c.SMTP.PasswordFile)
			if err != nil {
				return fmt.Errorf("smtp.password_file: %w", err)
			}
			c.SMTP.Password = p
		}
	}
	senders := 0
	for _, on := range []bool{c.SMTP.Enabled(), c.SendGrid.Enabled(), c.TwilioEmail.Enabled()} {
		if on {
			senders++
		}
	}
	if senders > 1 {
		return errors.New("configure one of smtp, sendgrid and twilio_email")
	}
	if sg := &c.SendGrid; sg.Enabled() {
		if sg.APIKey != "" && sg.APIKeyFile != "" {
			return errors.New("sendgrid: set api_key or api_key_file, not both")
		}
		if sg.APIKeyFile != "" {
			k, err := readSecretFile(baseDir, sg.APIKeyFile)
			if err != nil {
				return fmt.Errorf("sendgrid.api_key_file: %w", err)
			}
			sg.APIKey = k
		}
		if sg.APIKey == "" || strings.ContainsAny(sg.APIKey, " \r\n") {
			return errors.New("sendgrid.api_key is empty or not a single token")
		}
		if _, err := mail.ParseAddress(sg.From); err != nil {
			return fmt.Errorf("sendgrid.from: %w", err)
		}
		def(&sg.Region, "global")
		if sg.Region != "global" && sg.Region != "eu" {
			return errors.New("sendgrid.region must be global or eu")
		}
		def(&sg.Timeout, Duration(10*time.Second))
		if sg.Timeout.D() < time.Second || sg.Timeout.D() > time.Minute {
			return errors.New("sendgrid.timeout must be between 1s and 1m")
		}
	}
	if te := &c.TwilioEmail; te.Enabled() || te.APIKeySecret != "" || te.APIKeySecretFile != "" || te.From != "" {
		if te.APIKeySID != "" && te.APIKeySIDFile != "" {
			return errors.New("twilio_email: set api_key_sid or api_key_sid_file, not both")
		}
		if te.APIKeySIDFile != "" {
			k, err := readSecretFile(baseDir, te.APIKeySIDFile)
			if err != nil {
				return fmt.Errorf("twilio_email.api_key_sid_file: %w", err)
			}
			te.APIKeySID = k
		}
		if !twilioSIDRe.MatchString(te.APIKeySID) || (!strings.HasPrefix(te.APIKeySID, "SK") && !strings.HasPrefix(te.APIKeySID, "AC")) {
			return errors.New("twilio_email.api_key_sid must be an API key SID (SK...) or the account SID (AC...)")
		}
		if te.APIKeySecret != "" && te.APIKeySecretFile != "" {
			return errors.New("twilio_email: set api_key_secret or api_key_secret_file, not both")
		}
		if te.APIKeySecretFile != "" {
			k, err := readSecretFile(baseDir, te.APIKeySecretFile)
			if err != nil {
				return fmt.Errorf("twilio_email.api_key_secret_file: %w", err)
			}
			te.APIKeySecret = k
		}
		if te.APIKeySecret == "" || strings.ContainsAny(te.APIKeySecret, " \r\n") {
			return errors.New("twilio_email.api_key_secret is empty or not a single token")
		}
		from, err := mail.ParseAddress(te.From)
		if err != nil {
			return fmt.Errorf("twilio_email.from: %w", err)
		}
		// The API requires a sender name, and takes no Unicode in the sender.
		if strings.TrimSpace(from.Name) == "" {
			return errors.New(`twilio_email.from needs a display name, as in "Gatehouse <id@example.com>"`)
		}
		for _, r := range from.Name + from.Address {
			if r > 0x7e || r < 0x20 {
				return errors.New("twilio_email.from must be plain ASCII (the API takes no Unicode in the sender)")
			}
		}
		def(&te.Timeout, Duration(10*time.Second))
		if te.Timeout.D() < time.Second || te.Timeout.D() > time.Minute {
			return errors.New("twilio_email.timeout must be between 1s and 1m")
		}
	}
	for _, up := range c.Upstreams {
		if up.ID == "local" || up.ID == "passkey" || up.ID == "unlinked" {
			return fmt.Errorf("upstream id %q is reserved", up.ID)
		}
	}
	return nil
}
