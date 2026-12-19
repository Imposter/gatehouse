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
	// MinLength in characters. Default: local.password_min_length, which defaults to 10.
	// At least 8.
	MinLength int `yaml:"min_length"`
	// MaxLength in characters. Default 512. At least 64.
	MaxLength int `yaml:"max_length"`
	// RequireClasses is how many of lowercase, uppercase, digits and other characters a
	// password must mix. Default 0: NIST advises against composition rules, which make
	// passwords harder to remember without making them harder to guess.
	RequireClasses int `yaml:"require_classes"`
	// CommonList refuses the bundled list of the most common passwords. Default true.
	CommonList *bool `yaml:"common_list"`
	// ContextWords refuses passwords that are little more than the account's email, name,
	// the realm or the issuer's host name. Default true.
	ContextWords *bool `yaml:"context_words"`
	// DenyWords are more words a password may not be built from (the organisation's
	// name, its products), compared like the context words.
	DenyWords []string `yaml:"deny_words"`
	// BreachCheck refuses passwords known from data breaches (Have I Been Pwned).
	BreachCheck BreachCheck `yaml:"breach_check"`
	// WrongPassword: what a wrong password for an account does besides failing.
	WrongPassword WrongPassword `yaml:"wrong_password"`
}

// WrongPassword can email an account's owner when a wrong password is entered for it, so
// they hear of a guess long before it adds up to a lockout or the day's many-failures alert.
type WrongPassword struct {
	// NotifyUser emails the owner, with the network the password came from. Default false:
	// a typo of the owner's own is a wrong password too.
	NotifyUser bool `yaml:"notify_user"`
	// NotifyEvery is the least time between two of these emails to one account: whoever is
	// guessing can't use them to fill the owner's inbox. Default 1h; between 5m and 24h.
	NotifyEvery Duration `yaml:"notify_every"`
	// NotifySMS also texts the account's verified phone number, through sms (twilio or
	// webhook), as often as the email goes. Default false.
	NotifySMS bool `yaml:"notify_sms"`
}

// BreachCheck asks the Have I Been Pwned range API whether a password appears in known
// breaches. Only the first five hex digits of the password's SHA-1 leave the server
// (k-anonymity), and responses are padded so their size doesn't tell the suffix either.
type BreachCheck struct {
	Enabled bool `yaml:"enabled"`
	// MinCount is how many breaches a password must have appeared in to be refused.
	// Default 1.
	MinCount int `yaml:"min_count"`
	// FailOpen accepts the password when the API can't be reached in time (default true:
	// an outage of the API doesn't stop sign-ups and resets). false refuses it instead.
	FailOpen *bool `yaml:"fail_open"`
	// Timeout for the API call. Default 3s.
	Timeout Duration `yaml:"timeout"`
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
	// MaxFailures is how many wrong passwords and codes, together, within Window lock the
	// account. 0 (the default) turns the lockout off.
	MaxFailures int `yaml:"max_failures"`
	// Window the failures are counted in, from the first. Default 15m.
	Window Duration `yaml:"window"`
	// Duration of the lock. Default 15m; at most 24h (locks are always temporary).
	Duration Duration `yaml:"duration"`
	// NotifyUser emails the account's owner when it is locked. Default true.
	NotifyUser *bool `yaml:"notify_user"`
	// NotifySMS also texts the account's verified phone number when it is locked, through
	// sms (twilio or webhook). Default false.
	NotifySMS bool `yaml:"notify_sms"`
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
