package config

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// Passwords is the policy for new passwords (sign-up, change, reset, invitation). It
// follows NIST SP 800-63B rev. 4: a minimum length, a generous maximum, a check against
// commonly used, expected and breached passwords, and no composition rules unless an
// operator insists (require_classes). WrongPassword is what happens when one is guessed
// wrong.
type Passwords struct {
	// Minimum length: The fewest characters a new password may have. Left out, it is
	// local.password_min_length.
	MinLength int `yaml:"min_length" default:"10" min:"8" unit:"characters" docs:"configuration.md#passwords"`
	// Maximum length: The most characters a new password may have. Keep it generous, so
	// passphrases and password managers work.
	MaxLength int `yaml:"max_length" default:"512" min:"64" max:"4096" unit:"characters" advanced:"true"`
	// Required character classes: How many of lowercase, uppercase, digits and other
	// characters a password must mix. 0 asks for none, as NIST advises.
	//
	// Composition rules make passwords harder to remember without making them harder to
	// guess.
	RequireClasses int `yaml:"require_classes" default:"0" min:"0" max:"4" unit:"character classes"`
	// Refuse common passwords: Refuses passwords on the bundled list of the most common
	// ones, also with digits and symbols around them.
	CommonList *bool `yaml:"common_list" default:"true"`
	// Refuse context words: Refuses passwords that are little more than the account's email
	// address or name, the realm or the issuer's host name.
	ContextWords *bool `yaml:"context_words" default:"true"`
	// Denied words: More words a password may not be built from, such as the
	// organization's name or its products. Compared like the account's email and name.
	DenyWords []string `yaml:"deny_words"`
	// Breach check: Refuses passwords known from data breaches, by asking Have I Been
	// Pwned.
	BreachCheck BreachCheck `yaml:"breach_check" docs:"configuration.md#passwords"`
	// Wrong password notices: What a wrong password for an account does besides failing.
	WrongPassword WrongPassword `yaml:"wrong_password" docs:"configuration.md#wrong-passwords"`
}

// WrongPassword can email an account's owner when a wrong password is entered for it, so
// they hear of a guess long before it adds up to a lockout or the day's many-failures alert.
type WrongPassword struct {
	// Email the owner: Emails the account's owner when a wrong password is entered for it,
	// with the network it came from. Off by default: the owner's own typos count too.
	NotifyUser bool `yaml:"notify_user"`
	// Notice interval: The least time between two wrong-password notices to one account,
	// so whoever is guessing can't fill the owner's inbox.
	NotifyEvery Duration `yaml:"notify_every" default:"1h" min:"5m" max:"24h" advanced:"true"`
	// Text the owner: Also texts the account's verified phone number, as often as the email
	// goes. Needs sms.provider twilio or webhook.
	NotifySMS bool `yaml:"notify_sms" needs:"sms" docs:"configuration.md#text-message-notices"`
}

// BreachCheck asks the Have I Been Pwned range API whether a password appears in known
// breaches. Only the first five hex digits of the password's SHA-1 leave the server
// (k-anonymity), and responses are padded so their size doesn't tell the suffix either.
type BreachCheck struct {
	// Check breaches: Asks the Have I Been Pwned range API whether a new password appears in
	// known breaches. Only the first five hex digits of its SHA-1 leave the server.
	Enabled bool `yaml:"enabled"`
	// Minimum breach count: How many breaches a password must have appeared in to be
	// refused.
	MinCount int `yaml:"min_count" default:"1" min:"1" unit:"breaches" advanced:"true"`
	// Accept when unreachable: Accepts the password when the breach API can't be reached in
	// time, so an outage doesn't stop sign-ups and resets. Set false to refuse it instead.
	FailOpen *bool `yaml:"fail_open" default:"true" advanced:"true"`
	// Breach check timeout: How long to wait for the breach API.
	Timeout Duration `yaml:"timeout" default:"3s" max:"30s" advanced:"true"`
}

// UseCommonList and UseContextWords say whether those checks are on.
func (p *Passwords) UseCommonList() bool   { return p.CommonList == nil || *p.CommonList }
func (p *Passwords) UseContextWords() bool { return p.ContextWords == nil || *p.ContextWords }

// BreachFailOpen says whether a password is accepted when the breach API is unreachable.
func (b *BreachCheck) BreachFailOpen() bool { return b.FailOpen == nil || *b.FailOpen }

// Lockout locks an account for a while after too many wrong passwords or second-factor
// codes, wherever they come from. Off unless max_failures is set: Gatehouse's per-network
// throttling (local.max_failed_logins) already stops guessing without letting a stranger
// lock the owner out, which a lockout does by design. Only password and code sign-in is
// locked: passkeys and linked providers still work.
type Lockout struct {
	// Failures before a lock: How many wrong passwords and second-factor codes, together,
	// within the window lock the account. 0 turns the lockout off; otherwise at least 3.
	MaxFailures int `yaml:"max_failures" default:"0" min:"0" unit:"failures" docs:"configuration.md#account-lockout"`
	// Failure window: How long failures are counted for, from the first.
	Window Duration `yaml:"window" default:"15m" min:"1m" max:"24h"`
	// Lock duration: How long the account stays locked. At most 24 hours: locks are always
	// temporary.
	Duration Duration `yaml:"duration" default:"15m" min:"1m" max:"24h"`
	// Email the owner: Emails the account's owner when it is locked.
	NotifyUser *bool `yaml:"notify_user" default:"true"`
	// Text the owner: Also texts the account's verified phone number when it is locked.
	// Needs sms.provider twilio or webhook.
	NotifySMS bool `yaml:"notify_sms" needs:"sms" docs:"configuration.md#text-message-notices"`
}

// Enabled says whether accounts are locked after failures.
func (l *Lockout) Enabled() bool { return l.MaxFailures > 0 }

// Notify says whether the owner is emailed when the account is locked.
func (l *Lockout) Notify() bool { return l.NotifyUser == nil || *l.NotifyUser }

// finishTextNotices checks the notices sent by text message: they need an sms provider that
// sends Gatehouse's own text (Twilio Verify sends only its codes). After finishSMS.
func (c *Config) finishTextNotices() error {
	for _, n := range []struct {
		on   bool
		name string
	}{{c.Passwords.WrongPassword.NotifySMS, "passwords.wrong_password.notify_sms"}, {c.Lockout.NotifySMS, "lockout.notify_sms"}} {
		switch {
		case !n.on:
		case c.SMS.Provider == "":
			return fmt.Errorf("%s needs sms: set sms.provider (twilio or webhook)", n.name)
		case c.SMS.Provider == SMSTwilioVerify:
			return fmt.Errorf("%s needs sms.provider twilio or webhook: twilio_verify sends only its own codes", n.name)
		}
	}
	if c.Lockout.NotifySMS && !c.Lockout.Enabled() {
		return errors.New("lockout.notify_sms needs the lockout: set lockout.max_failures")
	}
	return nil
}

func (c *Config) finishPasswords() error {
	p := &c.Passwords
	switch {
	case p.MinLength == 0:
		p.MinLength = c.Local.PasswordMinLength
	case c.Local.PasswordMinLength != 10 && c.Local.PasswordMinLength != p.MinLength:
		// (10 is local.password_min_length's default: set or not, it yields.)
		return errors.New("passwords.min_length and local.password_min_length disagree: set one")
	}
	if p.MinLength < 8 {
		return errors.New("passwords.min_length must be at least 8")
	}
	c.Local.PasswordMinLength = p.MinLength // what older code and the UI read
	def(&p.MaxLength, 512)
	if p.MaxLength < 64 || p.MaxLength > 4096 {
		return errors.New("passwords.max_length must be between 64 and 4096")
	}
	if p.MaxLength < p.MinLength {
		return errors.New("passwords.max_length must not be less than min_length")
	}
	if p.RequireClasses < 0 || p.RequireClasses > 4 {
		return errors.New("passwords.require_classes must be between 0 and 4")
	}
	words := p.DenyWords[:0]
	for _, w := range p.DenyWords {
		if w = strings.ToLower(strings.TrimSpace(w)); w != "" {
			words = append(words, w)
		}
	}
	p.DenyWords = words
	b := &p.BreachCheck
	def(&b.MinCount, 1)
	def(&b.Timeout, Duration(3*time.Second))
	if b.MinCount < 1 {
		return errors.New("passwords.breach_check.min_count must be at least 1")
	}
	if b.Timeout.D() > 30*time.Second {
		return errors.New("passwords.breach_check.timeout must be at most 30s")
	}

	w := &p.WrongPassword
	def(&w.NotifyEvery, Duration(time.Hour))
	if w.NotifyEvery.D() < 5*time.Minute || w.NotifyEvery.D() > 24*time.Hour {
		return errors.New("passwords.wrong_password.notify_every must be between 5m and 24h")
	}

	l := &c.Lockout
	if l.MaxFailures < 0 {
		return errors.New("lockout.max_failures must not be negative")
	}
	def(&l.Window, Duration(15*time.Minute))
	def(&l.Duration, Duration(15*time.Minute))
	if l.Enabled() {
		if l.MaxFailures < 3 {
			return errors.New("lockout.max_failures must be at least 3 (or 0 for no lockout)")
		}
		if l.Window.D() < time.Minute || l.Window.D() > 24*time.Hour {
			return errors.New("lockout.window must be between 1m and 24h")
		}
		if l.Duration.D() < time.Minute || l.Duration.D() > 24*time.Hour {
			return fmt.Errorf("lockout.duration must be between 1m and 24h (a lock is always temporary)")
		}
	}
	return nil
}
