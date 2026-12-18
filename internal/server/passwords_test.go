package server

import (
	"strings"
	"testing"
)

func TestPasswordPolicy(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML+`
passwords: {min_length: 12, max_length: 64, deny_words: [Acme]}
`)
	owner := passwordOwner{Email: "rosalind.franklin@example.com", Name: "Rosalind Franklin"}
	for _, c := range []struct {
		pw, want string
	}{
		{"short pw", pwTooShort},
		{strings.Repeat("x", 30) + strings.Repeat("y", 35), pwTooShort}, // 65 > max_length
		{"zzzzzzzzzzzzzzzz", pwCommon},
		{"baseball2024!", pwCommon},  // a common password, decorated
		{"PASSWORD123456", pwCommon}, // compared lowercased
		{"rosalind.franklin@example.com", pwContext},
		{"rosalindfranklin1", pwContext},
		{"franklin-example", pwContext},
		{"acme-gatehouse!", pwContext},
		{"localhost-rosalind", pwContext},    // the issuer's host name
		{"ｒｏｓａｌｉｎｄfranklin", pwContext},      // full-width letters normalise to the same word
		{"rosalind loves the mountains", ""}, // a context word in a longer password is fine
		{strongPW, ""},
		{strings.Repeat("ab", 32), ""}, // 64 characters
	} {
		if got := e.gh.checkNewPassword(e.ctx(), c.pw, owner); got != c.want {
			t.Errorf("%q: %q, want %q", c.pw, got, c.want)
		}
	}

	// Through the API: sign-up, change and reset answer with the reason.
	b := e.browser()
	id, csrf := b.loginPage(webReq())
	if st, out := b.call("POST", "/api/v1/interactions/"+id+"/signup", csrf, map[string]any{"email": "pat@example.com", "password": "football12345"}); st != 400 || out.Error != pwCommon {
		t.Errorf("common password at sign-up: %d %v", st, out)
	}
	var ix interactionView
	_, ix = b.interaction(id)
	if p := ix.Local.PasswordPolicy; p.MinLength != 12 || p.MaxLength != 64 || p.BreachCheck {
		t.Errorf("policy shown at sign-up: %+v", p)
	}
	b.signup("pat@example.com")
	csrf = account(t, b).CSRF
	if st, out := b.call("POST", "/api/v1/account/password", csrf, map[string]any{"current": strongPW, "new": "pat@example.com"}); st != 400 || out.Error != pwContext {
		t.Errorf("email as the new password: %d %v", st, out)
	}
	if p := account(t, b).Security.PasswordPolicy; p.MinLength != 12 {
		t.Errorf("policy on the account page: %+v", p)
	}
}

func TestPasswordClasses(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML+"passwords: {require_classes: 3}\n")
	if got := e.gh.checkNewPassword(e.ctx(), strongPW, passwordOwner{}); got != pwClasses {
		t.Errorf("one class: %q", got)
	}
	if got := e.gh.checkNewPassword(e.ctx(), "Correct horse battery 9", passwordOwner{}); got != "" {
		t.Errorf("four classes: %q", got)
	}
}

func TestBreachedPasswords(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML+"passwords: {breach_check: {enabled: true, min_count: 2}}\n")
	e.pwned.add("a breached passphrase", 40)
	e.pwned.add("breached only once here", 1)
	b := e.browser()
	id, csrf := b.loginPage(webReq())
	if st, out := b.call("POST", "/api/v1/interactions/"+id+"/signup", csrf, map[string]any{"email": "kim@example.com", "password": "a breached passphrase"}); st != 400 || out.Error != pwBreached {
		t.Errorf("breached password at sign-up: %d %v", st, out)
	}
	e.pwned.mu.Lock()
	for i, p := range e.pwned.prefixes {
		if len(p) != 5 || !e.pwned.padding[i] {
			t.Errorf("request %d: prefix %q padding %v: only five hex digits, with padding", i, p, e.pwned.padding[i])
		}
	}
	e.pwned.mu.Unlock()
	if got := e.gh.checkNewPassword(e.ctx(), "breached only once here", passwordOwner{}); got != "" {
		t.Errorf("below min_count: %q", got)
	}
	b.signup("kim@example.com")

	// Reset: a breached password is refused before the link is spent.
	other := e.browser()
	other.send("/api/v1/password/forgot", map[string]any{"email": "kim@example.com"})
	tok := linkToken(t, e.mail.waitFor(t, "kim@example.com", "Reset your password").Body)
	if st, out := other.send("/api/v1/password/reset", map[string]any{"token": tok, "password": "a breached passphrase"}); st != 400 || out.Error != pwBreached {
		t.Errorf("breached password at reset: %d %v", st, out)
	}
	// fail_open (the default): the API being down doesn't stop a reset.
	e.pwned.setDown(true)
	if st, out := other.send("/api/v1/password/reset", map[string]any{"token": tok, "password": "an unbreached passphrase"}); st != 200 {
		t.Errorf("reset with the API down (fail open): %d %v", st, out)
	}

	closed := newEnv(t, accountsYAML+"passwords: {breach_check: {enabled: true, fail_open: false}}\n")
	closed.pwned.setDown(true)
	if got := closed.gh.checkNewPassword(closed.ctx(), strongPW, passwordOwner{}); got != pwUnavailable {
		t.Errorf("API down, fail closed: %q", got)
	}
	nb := closed.browser()
	id, csrf = nb.loginPage(webReq())
	if st, out := nb.call("POST", "/api/v1/interactions/"+id+"/signup", csrf, map[string]any{"email": "kim@example.com", "password": strongPW}); st != 503 || out.Error != pwUnavailable {
		t.Errorf("sign-up with the API down, fail closed: %d %v", st, out)
	}
}
