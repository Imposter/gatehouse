package config

import (
	"errors"
	"time"
)

// EmailCode is passwordless sign-in with a one-time code sent by email (local.email_code):
// the user enters their address, gets a code, and types it on the page that asked for it.
type EmailCode struct {
	// Email code sign-in: Adds "Email me a code" to the sign-in page: people sign in with a
	// one-time code sent to their address. Needs local accounts and email (SMTP, SendGrid or
	// Twilio Email).
	Enabled bool `yaml:"enabled" docs:"configuration.md#local-accounts"`
	// Code lifetime: How long an emailed code works.
	TTL Duration `yaml:"ttl" default:"10m" min:"1m" max:"1h" advanced:"true"`
	// Code length: How many digits an emailed code has.
	Length int `yaml:"length" default:"6" min:"6" max:"8" unit:"digits" advanced:"true"`
	// Email code as second factor: Also offers an emailed code as the second step after a
	// password, counting toward a second factor that policy or an ACR level requires. It is
	// weaker than an authenticator app or a passkey: a mailbox usually resets the password too.
	SecondFactor bool `yaml:"second_factor" docs:"security.md"`
	// Sign-up by email code: Lets someone new sign up with an emailed code (or link) alone,
	// without choosing a password. Follows sign-up: nobody new with `invite`, only the sign-up
	// domains with `domains`. Needs email codes or magic links on.
	Signup bool `yaml:"signup" docs:"configuration.md#sign-up-without-a-password"`
}

// MagicLink is passwordless sign-in with a link sent by email (local.magic_link). The link
// signs in only in the browser that asked for it; opened anywhere else, it signs nobody in
// and the page says to open it there or type the email's code there instead. (The email
// always has the code too, so magic_link alone still offers it as the fallback.)
type MagicLink struct {
	// Magic link sign-in: Puts a sign-in link in the sign-in email, which works only in the
	// browser that asked for it. Needs local accounts and email (SMTP, SendGrid or Twilio
	// Email).
	Enabled bool `yaml:"enabled" docs:"configuration.md#local-accounts"`
	// Link lifetime: How long an emailed sign-in link works.
	TTL Duration `yaml:"ttl" default:"15m" min:"1m" max:"1h" advanced:"true"`
}

// EmailSignIn reports whether people can sign in with an emailed code or link.
func (c *Config) EmailSignIn() bool {
	return c.LocalEnabled() && (c.Local.EmailCode.Enabled || c.Local.MagicLink.Enabled)
}

// EmailSignup reports whether people can sign up with an emailed code or link alone (with
// addresses SignupAllowed accepts).
func (c *Config) EmailSignup() bool {
	return c.EmailSignIn() && c.Local.EmailCode.Signup && c.Local.Signup != SignupInvite
}

// EmailSecondFactor reports whether an emailed code may be the second step.
func (c *Config) EmailSecondFactor() bool {
	return c.LocalEnabled() && c.Local.EmailCode.SecondFactor
}

func (c *Config) finishEmailSignIn() error {
	ec, ml := &c.Local.EmailCode, &c.Local.MagicLink
	def(&ec.TTL, Duration(10*time.Minute))
	def(&ec.Length, 6)
	def(&ml.TTL, Duration(15*time.Minute))
	if ec.TTL.D() < time.Minute || ec.TTL.D() > time.Hour {
		return errors.New("local.email_code.ttl must be between 1m and 1h")
	}
	if ml.TTL.D() < time.Minute || ml.TTL.D() > time.Hour {
		return errors.New("local.magic_link.ttl must be between 1m and 1h")
	}
	if ec.Length < 6 || ec.Length > 8 {
		return errors.New("local.email_code.length must be between 6 and 8")
	}
	if (ec.Enabled || ml.Enabled || ec.SecondFactor) && !c.MailEnabled() {
		return errors.New("local.email_code and local.magic_link need email (smtp, sendgrid or twilio_email)")
	}
	if (ec.Enabled || ml.Enabled || ec.SecondFactor) && !c.LocalEnabled() {
		return errors.New("local.email_code and local.magic_link need local accounts (local.enabled)")
	}
	if ec.Signup && !ec.Enabled && !ml.Enabled {
		return errors.New("local.email_code.signup needs local.email_code.enabled or local.magic_link.enabled")
	}
	return nil
}
