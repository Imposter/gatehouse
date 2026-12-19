package config

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// ACR defines authentication context class references (OpenID Connect acr): named levels
// of assurance, each reached by a sign-in whose amr has all of the level's methods. Off
// unless levels are listed. With levels, ID and access tokens carry the strongest level the
// sign-in reached as acr, apps can ask for a level with acr_values or (as essential) the
// claims parameter, clients and resources can require one (require_acr), and a session
// short of a level asked for is stepped up: the user is asked for a second factor only,
// without signing in again from the start.
type ACR struct {
	// ACR levels: The levels of assurance, weakest first; tokens carry the strongest one the
	// sign-in reached as acr. Empty turns ACR levels and step-up off.
	Levels []ACRLevel `yaml:"levels" docs:"configuration.md#acr-levels-and-step-up"`
}

// ACRLevel is one level.
type ACRLevel struct {
	// ACR value: The value tokens carry and apps ask for, such as a URN or a number.
	// Printable ASCII without spaces, up to 128 characters, each listed once.
	Value string `yaml:"value" example:"urn:example:acr:mfa"`
	// Required methods: The methods the sign-in must have used to reach the level: pwd,
	// otp, hwk, user, mfa, sms, email or fed (RFC 8176). Empty means every sign-in reaches it.
	AMR []string `yaml:"amr"`
}

var acrValueRe = regexp.MustCompile(`^[\x21-\x7e]{1,128}$`)

// KnownAMR are the method references Gatehouse records in amr.
var KnownAMR = []string{"pwd", "otp", "hwk", "user", "mfa", "sms", "email", "fed"}

// ACREnabled reports whether acr levels are configured.
func (c *Config) ACREnabled() bool { return len(c.ACR.Levels) > 0 }

// ACRValues lists the configured levels' values, weakest first.
func (c *Config) ACRValues() []string {
	out := make([]string, len(c.ACR.Levels))
	for i, l := range c.ACR.Levels {
		out[i] = l.Value
	}
	return out
}

// ACRIndex is the position of a level (its strength), or -1 for an unknown value.
func (c *Config) ACRIndex(value string) int {
	return slices.IndexFunc(c.ACR.Levels, func(l ACRLevel) bool { return l.Value == value })
}

// ACRReached reports whether a sign-in with this amr reached the level value.
func (c *Config) ACRReached(value, amr string) bool {
	i := c.ACRIndex(value)
	if i < 0 {
		return false
	}
	have := strings.Fields(amr)
	for _, l := range c.ACR.Levels[i:] {
		if !slices.ContainsFunc(l.AMR, func(m string) bool { return !slices.Contains(have, m) }) {
			return true
		}
	}
	return false
}

// ACRFor is the strongest level a sign-in with this amr reached, or "" for none.
func (c *Config) ACRFor(amr string) string {
	for i := len(c.ACR.Levels) - 1; i >= 0; i-- {
		if c.ACRReached(c.ACR.Levels[i].Value, amr) {
			return c.ACR.Levels[i].Value
		}
	}
	return ""
}

func (c *Config) finishACR() error {
	seen := map[string]bool{}
	for _, l := range c.ACR.Levels {
		if !acrValueRe.MatchString(l.Value) {
			return errors.New("acr.levels: each level needs a value (printable ASCII, no spaces)")
		}
		if seen[l.Value] {
			return fmt.Errorf("acr.levels: %q is listed twice", l.Value)
		}
		seen[l.Value] = true
		for _, m := range l.AMR {
			if !slices.Contains(KnownAMR, m) {
				return fmt.Errorf("acr level %s: amr %q is not one of %s", l.Value, m, strings.Join(KnownAMR, ", "))
			}
		}
	}
	check := func(where, v string) error {
		if v != "" && !seen[v] {
			return fmt.Errorf("%s: require_acr %q is not a level in acr.levels", where, v)
		}
		return nil
	}
	for _, cl := range c.Clients {
		if err := check("client "+cl.ID, cl.RequireACR); err != nil {
			return err
		}
	}
	for _, r := range c.Resources {
		if err := check("resource "+r.URL, r.RequireACR); err != nil {
			return err
		}
	}
	return nil
}
