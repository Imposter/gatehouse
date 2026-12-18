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

// SignupAllowed reports whether someone may create a password account for this email.
func (c *Config) SignupAllowed(email string) bool {
	if !c.LocalEnabled() {
		return false
	}
	switch c.Local.Signup {
	case "open":
		return true
	case "domains":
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
	def(&c.Local.Signup, "invite")
	switch c.Local.Signup {
	case "invite", "open":
	case "domains":
		if len(c.Local.SignupDomains) == 0 {
			return errors.New("local.signup is domains: list local.signup_domains")
		}
		if !c.MailEnabled() {
			return errors.New("local.signup is domains: configure smtp or sendgrid, since the address must be verified by email")
		}
	default:
		return fmt.Errorf("local.signup must be invite, domains or open, not %q", c.Local.Signup)
	}
	c.Local.SignupDomains = lowerAll(c.Local.SignupDomains)
	if c.Local.RequireVerifiedEmail != nil && *c.Local.RequireVerifiedEmail && !c.MailEnabled() {
		return errors.New("local.require_verified_email needs smtp or sendgrid")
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
	if sg := &c.SendGrid; sg.Enabled() {
		if c.SMTP.Enabled() {
			return errors.New("configure smtp or sendgrid, not both")
		}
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
	for _, up := range c.Upstreams {
		if up.ID == "local" || up.ID == "passkey" || up.ID == "unlinked" {
			return fmt.Errorf("upstream id %q is reserved", up.ID)
		}
	}
	return nil
}
