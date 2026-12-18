package server

import (
	"slices"
	"testing"
	"time"

	"github.com/Imposter/gatehouse/internal/config"
)

// createAccount signs up and confirms a password account without signing in.
func (b *browser) createAccount(email string) {
	b.e.t.Helper()
	id, csrf := b.loginPage(webReq())
	if st, out := b.call("POST", "/api/v1/interactions/"+id+"/signup", csrf, map[string]any{"email": email, "name": "Pat", "password": strongPW}); st != 200 {
		b.e.t.Fatalf("signup %d %v", st, out)
	}
	tok := linkToken(b.e.t, b.e.mail.waitFor(b.e.t, email, "Confirm your email").Body)
	if st, out := b.send("/api/v1/email/verify", map[string]any{"token": tok, "password": strongPW}); st != 200 {
		b.e.t.Fatalf("verify %d %v", st, out)
	}
}

// loginToActions signs in with the password and expects the required actions page; it
// returns the interaction and what the page shows.
func (b *browser) loginToActions(email string, a *authReq) (string, apiActions) {
	b.e.t.Helper()
	id, csrf := b.loginPage(a)
	st, out := b.call("POST", "/api/v1/interactions/"+id+"/password", csrf, map[string]any{"email": email, "password": strongPW})
	if st != 200 {
		b.e.t.Fatalf("password %d %v", st, out)
	}
	u := b.follow(out.Redirect)
	if u.Path != "/ui/actions" {
		b.e.t.Fatalf("after sign-in: %s, want the actions page", u)
	}
	id = u.Query().Get("i")
	st, out = b.call("GET", "/api/v1/interactions/"+id+"/actions", "", nil)
	if st != 200 {
		b.e.t.Fatalf("actions %d %v", st, out)
	}
	return id, as[apiActions](out)
}

// continueActions asks to go back to the app: the redirect, or the error.
func (b *browser) continueActions(id, csrf string) (int, reply) {
	b.e.t.Helper()
	return b.call("POST", "/api/v1/interactions/"+id+"/actions/continue", csrf, nil)
}

func TestRequiredActionsFromAdmin(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML)
	b := e.browser()
	b.createAccount("eve@example.com")
	u, _ := e.store.UserByVerifiedEmail(e.ctx(), "eve@example.com")
	if st, out := e.admin("PUT", "/users/"+u.ID+"/required-actions", map[string]any{"actions": []string{"dance"}}); st != 400 || out.Error != "invalid_action" {
		t.Errorf("unknown action: %d %v", st, out)
	}
	if st, out := e.admin("PUT", "/users/"+u.ID+"/required-actions", map[string]any{"actions": []string{"update_password", "update_profile"}}); st != 204 {
		t.Fatalf("set: %d %v", st, out)
	}

	// prompt=none can't show the page.
	silent := webReq()
	silent.prompt = "none"
	a := webReq()
	id, actions := b.loginToActions("eve@example.com", a)
	if !slices.Equal(actions.Actions, []string{"update_password", "update_profile"}) {
		t.Fatalf("actions %v", actions.Actions)
	}
	if loc := b.follow(e.authorizeURL(silent)); loc.Query().Get("error") != "interaction_required" {
		t.Errorf("prompt=none: %s", loc)
	}
	// Another browser can't see or continue it.
	if st, _ := e.browser().call("GET", "/api/v1/interactions/"+id+"/actions", "", nil); st != 403 {
		t.Errorf("another browser: %d", st)
	}
	if st, out := b.continueActions(id, actions.CSRF); st != 409 || out.Error != "actions_pending" {
		t.Fatalf("continue too early: %d %v", st, out)
	}
	csrf := account(t, b).CSRF
	if st, out := b.call("POST", "/api/v1/account/password", csrf, map[string]any{"current": strongPW, "new": strongPW + "-2"}); st != 204 {
		t.Fatalf("change password: %d %v", st, out)
	}
	if st, _ := b.call("PATCH", "/api/v1/account/profile", csrf, map[string]any{"name": "Eve"}); st != 204 {
		t.Fatal("profile")
	}
	st, out := b.continueActions(id, actions.CSRF)
	if st != 200 {
		t.Fatalf("continue: %d %v", st, out)
	}
	b.finish(out, a)
	if u, _ := e.store.User(e.ctx(), u.ID); len(u.RequiredActions) != 0 {
		t.Errorf("left: %v", u.RequiredActions)
	}
}

func TestRequiredActionsTerms(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML+"terms: {version: \"2026-01\", url: https://example.com/terms, required: true}\n")
	b := e.browser()
	b.createAccount("eve@example.com")
	a := webReq()
	id, actions := b.loginToActions("eve@example.com", a)
	if !slices.Equal(actions.Actions, []string{"accept_terms"}) || actions.Terms == nil || actions.Terms.Version != "2026-01" {
		t.Fatalf("actions %+v", actions)
	}
	if st, out := b.call("POST", "/api/v1/interactions/"+id+"/actions/terms", actions.CSRF, map[string]any{"version": "2025-12"}); st != 409 || out.Error != "terms_changed" {
		t.Errorf("old version: %d %v", st, out)
	}
	before := time.Now().Unix()
	if st, out := b.call("POST", "/api/v1/interactions/"+id+"/actions/terms", actions.CSRF, map[string]any{"version": "2026-01"}); st != 204 {
		t.Fatalf("accept: %d %v", st, out)
	}
	st, out := b.continueActions(id, actions.CSRF)
	if st != 200 {
		t.Fatalf("continue: %d %v", st, out)
	}
	b.finish(out, a)
	u, _ := e.store.UserByVerifiedEmail(e.ctx(), "eve@example.com")
	if u.TermsVersion != "2026-01" || u.TermsAcceptedAt < before {
		t.Errorf("stored %q at %d", u.TermsVersion, u.TermsAcceptedAt)
	}
	if evs, _ := e.store.AuditEvents(e.ctx(), "terms_accepted", 10); len(evs) != 1 || evs[0].UserID != u.ID {
		t.Errorf("audit: %v", evs)
	}
	// Signed in again: nothing to do. An admin can ask again.
	e.browser().passwordLogin("eve@example.com", strongPW)
	if st, out := e.admin("PUT", "/users/"+u.ID+"/required-actions", map[string]any{"actions": []string{"accept_terms"}}); st != 204 {
		t.Fatalf("ask again: %d %v", st, out)
	}
	if _, actions := e.browser().loginToActions("eve@example.com", webReq()); !slices.Equal(actions.Actions, []string{"accept_terms"}) {
		t.Errorf("asked again: %v", actions.Actions)
	}
}

// mfa.required_for: users it names set up a second factor before going back to the app.
func TestRequiredActionsMFAPolicy(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML+"mfa: {required_for: {emails: [eve@example.com]}}\n")
	b := e.browser()
	b.createAccount("eve@example.com")
	b.createAccount("bob@example.com")
	e.browser().passwordLogin("bob@example.com", strongPW) // not named: no actions

	a := webReq()
	id, actions := b.loginToActions("eve@example.com", a)
	if !slices.Equal(actions.Actions, []string{"configure_mfa"}) {
		t.Fatalf("actions %v", actions.Actions)
	}
	b.enableTOTP()
	st, out := b.continueActions(id, actions.CSRF)
	if st != 200 {
		t.Fatalf("continue: %d %v", st, out)
	}
	b.finish(out, a)
}

// Attributes required at sign-up that an account lacks (added later, or an invited account)
// are asked for as update_profile.
func TestRequiredActionsAttributes(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML)
	b := e.browser()
	b.createAccount("eve@example.com")
	u, _ := e.store.UserByVerifiedEmail(e.ctx(), "eve@example.com")
	e.cfg.Attributes = append(e.cfg.Attributes, &config.Attribute{Name: "department", Type: config.AttrString, Label: "Department", UserEditable: true, RequiredAtSignup: true, MaxLength: 256})
	if !e.gh.missingAttributes(e.ctx(), u) {
		t.Fatal("missing attribute not seen")
	}
	if got := e.gh.pendingActions(e.ctx(), u); !slices.Equal(got, []string{"update_profile"}) {
		t.Errorf("actions %v", got)
	}
}
