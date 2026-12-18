package config

import (
	"errors"
	"time"
)

// EmailCode is passwordless sign-in with a one-time code sent by email (local.email_code):
// the user enters their address, gets a code, and types it on the page that asked for it.
type EmailCode struct {
	Enabled bool `yaml:"enabled"`
	// TTL is how long a code works. Default 10m, between 1m and 1h.
	TTL Duration `yaml:"ttl"`
	// Length is the number of digits. Default 6, between 6 and 8.
	Length int `yaml:"length"`
	// SecondFactor also offers an emailed code as the second step after a password, and
	// counts it toward a second factor required by policy or an ACR level. A mailbox is
	// usually what resets the password too, so it is a weaker second factor than an
	// authenticator app or a passkey (see docs/security.md). Default false.
	SecondFactor bool `yaml:"second_factor"`
}

// MagicLink is passwordless sign-in with a link sent by email (local.magic_link). The link
// signs in only in the browser that asked for it; opened anywhere else, it signs nobody in
// and the page says to open it there or type the email's code there instead. (The email
// always has the code too, so magic_link alone still offers it as the fallback.)
type MagicLink struct {
	Enabled bool `yaml:"enabled"`
	// TTL is how long a link works. Default 15m, between 1m and 1h.
	TTL Duration `yaml:"ttl"`
}

// EmailSignIn reports whether people can sign in with an emailed code or link.
func (c *Config) EmailSignIn() bool {
	return c.LocalEnabled() && (c.Local.EmailCode.Enabled || c.Local.MagicLink.Enabled)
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
	return nil
}
