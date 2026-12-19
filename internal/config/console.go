package config

import (
	"errors"
	"fmt"
	"time"
)

// Console is the admin web console: users of the realm sign in to <issuer>/admin/ with
// their own account, and get the level of the first rule that matches them. Admin may do
// everything the admin API does; Operator the support work (disable, unlock, reset links
// and second factors, sessions, grants, group membership, webhook redelivery); Viewer
// only reads. The console is on when any rule is set.
type Console struct {
	// Console admins: An access rule naming who gets the admin console at the admin level:
	// everything the admin API does. Any rule turns the console on.
	Access *Access `yaml:"access" docs:"admin.md#admin-console"`
	// Console operators: An access rule naming who gets the console at the operator level:
	// support work such as disabling, unlocking, reset links, second factors and sessions.
	Operators *Access `yaml:"operators"`
	// Console viewers: An access rule naming who gets the console read-only.
	Viewers *Access `yaml:"viewers"`
	// Require a second factor: Admits only console sessions signed in with a second factor
	// or a passkey.
	RequireMFA *bool `yaml:"require_mfa" default:"true"`
	// Re-authentication window: How recent a sign-in the console's sensitive changes need.
	// Empty or 0 uses account.reauth_window.
	ReauthWindow Duration `yaml:"reauth_window" advanced:"true"`
	// Impersonation: Lets support staff sign in as a user for a while, from the console.
	// Off unless set; it needs a console rule.
	Impersonation *Impersonation `yaml:"impersonation" docs:"admin.md#impersonation"`
}

// Impersonation is signing in as another user from the console, for support.
type Impersonation struct {
	// Who may impersonate: An access rule naming the console users, of any level, who may
	// sign in as a user. Required; it can't be every user.
	Access *Access `yaml:"access"`
	// Impersonation length: How long one impersonation lasts.
	TTL Duration `yaml:"ttl" default:"15m" min:"1m" max:"1h"`
	// Email the user: Emails the user when someone starts impersonating them.
	NotifyUser *bool `yaml:"notify_user" default:"true"`
	// Impersonate console users: Allows impersonating users who have console access
	// themselves.
	AllowAdmins bool `yaml:"allow_admins"`
}

// Enabled reports whether any console rule is set.
func (c *Console) Enabled() bool {
	return c != nil && (c.Access != nil || c.Operators != nil || c.Viewers != nil)
}

// MFARequired reports whether console sessions need a second factor.
func (c *Console) MFARequired() bool { return c.RequireMFA == nil || *c.RequireMFA }

// Notify reports whether an impersonated user is emailed.
func (i *Impersonation) Notify() bool { return i.NotifyUser == nil || *i.NotifyUser }

func (c *Console) finish() error {
	for _, x := range []struct {
		name string
		a    *Access
	}{{"access", c.Access}, {"operators", c.Operators}, {"viewers", c.Viewers}} {
		if x.a == nil {
			continue
		}
		if x.a.empty() {
			return fmt.Errorf("console.%s is empty", x.name)
		}
		if x.a.AnyUser {
			return fmt.Errorf("console.%s: any_user would make every user a console user", x.name)
		}
		if err := x.a.normalize(); err != nil {
			return fmt.Errorf("console.%s: %w", x.name, err)
		}
	}
	if c.ReauthWindow < 0 {
		return errors.New("console.reauth_window must not be negative")
	}
	if i := c.Impersonation; i != nil {
		if !c.Enabled() {
			return errors.New("console.impersonation needs a console rule (access, operators or viewers)")
		}
		if i.Access == nil || i.Access.empty() || i.Access.AnyUser {
			return errors.New("console.impersonation.access: name who may impersonate (emails, subjects, domains or groups)")
		}
		if err := i.Access.normalize(); err != nil {
			return fmt.Errorf("console.impersonation.access: %w", err)
		}
		def(&i.TTL, Duration(15*time.Minute))
		if i.TTL.D() < time.Minute || i.TTL.D() > time.Hour {
			return errors.New("console.impersonation.ttl must be between 1m and 1h")
		}
	}
	return nil
}

// Console is the realm's admin console settings (the realm's own admin.console, else the
// server-wide one), or nil when the console is off.
func (c *Config) Console() *Console {
	if c.Admin.Console.Enabled() {
		return c.Admin.Console
	}
	if c.serverAdmin != nil && c.serverAdmin.Console.Enabled() {
		return c.serverAdmin.Console
	}
	return nil
}
