package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Imposter/gatehouse/internal/otp"
)

const accountsYAML = `
local: {signup: open}
smtp: {host: mail.test, from: "Gatehouse <gatehouse@example.com>"}
`

const strongPW = "correct horse battery staple"

// loginPage starts an authorization request and returns the login page's interaction.
func (b *browser) loginPage(a *authReq) (id, csrf string) {
	b.e.t.Helper()
	u := b.follow(b.e.authorizeURL(a))
	if !strings.HasSuffix(u.Path, "/ui/login") {
		b.e.t.Fatalf("expected the login page, got %s", u)
	}
	id = u.Query().Get("i")
	st, ix := b.interaction(id)
	if st != 200 || ix.Stage != "login" {
		b.e.t.Fatalf("interaction %d %+v", st, ix)
	}
	return id, ix.CSRF
}

// finish follows a {redirect} answer through /resume and consent to the client's code.
func (b *browser) finish(out reply, a *authReq) tokenReply {
	b.e.t.Helper()
	target := out.Redirect
	if target == "" {
		b.e.t.Fatalf("no redirect in %v", out)
	}
	u := b.follow(target)
	if u.Path == "/ui/consent" {
		u = b.consent(u, "allow", false)
	}
	st, tok := b.e.redeemCode(a, b.e.codeFrom(u, a))
	if st != 200 {
		b.e.t.Fatalf("token %d %v", st, tok)
	}
	return tok
}

func webReq() *authReq {
	return &authReq{clientID: "web", redirect: webRedirect, scope: "openid email"}
}

// signup creates and verifies a password account, and returns its tokens.
func (b *browser) signup(email string) tokenReply {
	b.e.t.Helper()
	a := webReq()
	id, csrf := b.loginPage(a)
	st, out := b.call("POST", "/api/v1/interactions/"+id+"/signup", csrf, map[string]any{"email": email, "name": "Pat", "password": strongPW})
	if st != 200 || out.Stage != "check_email" {
		b.e.t.Fatalf("signup %d %v", st, out)
	}
	tok := linkToken(b.e.t, b.e.mail.waitFor(b.e.t, email, "Confirm your email").Body)
	if st, out := b.send("/api/v1/email/verify", map[string]any{"token": tok, "password": strongPW}); st != 200 {
		b.e.t.Fatalf("verify %d %v", st, out)
	}
	return b.passwordLogin(email, strongPW)
}

func (b *browser) passwordLogin(email, pw string) tokenReply {
	b.e.t.Helper()
	a := webReq()
	id, csrf := b.loginPage(a)
	st, out := b.call("POST", "/api/v1/interactions/"+id+"/password", csrf, map[string]any{"email": email, "password": pw})
	if st != 200 {
		b.e.t.Fatalf("password login %d %v", st, out)
	}
	return b.finish(out, a)
}

func TestSignupVerifyAndPasswordLogin(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML)
	b := e.browser()
	a := webReq()
	id, csrf := b.loginPage(a)

	if st, out := b.call("POST", "/api/v1/interactions/"+id+"/signup", csrf, map[string]any{"email": "pat@example.com", "password": "short"}); st != 400 || out.Error != "weak_password" {
		t.Errorf("weak password: %d %v", st, out)
	}
	if st, _ := b.call("POST", "/api/v1/interactions/"+id+"/signup", "", map[string]any{"email": "pat@example.com", "password": strongPW}); st != 403 {
		t.Errorf("signup without CSRF: %d", st)
	}
	st, out := b.call("POST", "/api/v1/interactions/"+id+"/signup", csrf, map[string]any{"email": "Pat@Example.com", "name": "Pat", "password": strongPW})
	if st != 200 || out.Stage != "check_email" {
		t.Fatalf("signup %d %v", st, out)
	}
	// Unverified: the password is right, but sign-in waits for the email.
	id2, csrf2 := b.loginPage(webReq())
	if _, out := b.call("POST", "/api/v1/interactions/"+id2+"/password", csrf2, map[string]any{"email": "pat@example.com", "password": strongPW}); out.Stage != "check_email" {
		t.Errorf("unverified login: %v", out)
	}
	tok := linkToken(t, e.mail.waitFor(t, "pat@example.com", "Confirm your email").Body)
	// Opening the link alone confirms nothing: the account's password is needed (a mail
	// scanner, or the address's owner clicking a stranger's sign-up link, can't verify it).
	if st, out := b.send("/api/v1/links/inspect", map[string]any{"token": tok}); st != 200 || as[apiLinkInfo](out).Confirm != "password" {
		t.Errorf("inspect: %d %v", st, out)
	}
	if st, out := e.browser().send("/api/v1/email/verify", map[string]any{"token": tok}); st != 401 || out.Error != "password_required" {
		t.Errorf("verified without the password: %d %v", st, out)
	}
	if st, _ := e.browser().send("/api/v1/email/verify", map[string]any{"token": tok, "password": "not the password"}); st != 401 {
		t.Errorf("verified with a wrong password: %d", st)
	}
	if st, _ := b.send("/api/v1/email/verify", map[string]any{"token": tok, "password": strongPW}); st != 200 {
		t.Fatalf("verify: %d", st)
	}
	if st, _ := b.send("/api/v1/email/verify", map[string]any{"token": tok, "password": strongPW}); st != 404 {
		t.Errorf("verification link reused: %d", st)
	}
	tokens := b.passwordLogin("pat@example.com", strongPW)
	idt := idtClaims(t, tokens.IDToken)
	if idt.Email != "pat@example.com" || idt.EmailVerified == nil || !*idt.EmailVerified {
		t.Errorf("id token %+v", idt)
	}
	if amr := idt.AMR; len(amr) != 1 || amr[0] != "pwd" {
		t.Errorf("amr %v", idt.AMR)
	}
	if amr := atClaims(t, tokens.AccessToken).AMR; len(amr) != 1 || amr[0] != "pwd" {
		t.Errorf("access token amr %v", amr)
	}

	// Signing up again with the same address doesn't reveal the account: the owner gets an email.
	nb := e.browser()
	id3, csrf3 := nb.loginPage(webReq())
	if st, out := nb.call("POST", "/api/v1/interactions/"+id3+"/signup", csrf3, map[string]any{"email": "pat@example.com", "password": strongPW}); st != 200 || out.Stage != "check_email" {
		t.Errorf("duplicate sign-up: %d %v", st, out)
	}
	e.mail.waitFor(t, "pat@example.com", "already have an account")
}

func TestWrongPasswordLockout(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML)
	b := e.browser()
	b.signup("lee@example.com")
	// Each attempt in a fresh browser (the signed-up one already has a session).
	attempt := func(pw string) (int, reply) {
		nb := e.browser()
		id, csrf := nb.loginPage(webReq())
		return nb.call("POST", "/api/v1/interactions/"+id+"/password", csrf, map[string]any{"email": "lee@example.com", "password": pw})
	}
	if st, out := attempt("nope nope nope"); st != 401 || out.Error != "invalid_credentials" {
		t.Fatalf("wrong password: %d %v", st, out)
	}
	if st, out := attempt(strongPW + "x"); st != 401 {
		t.Fatalf("%d %v", st, out)
	}
	// Unknown accounts look the same as wrong passwords.
	nb := e.browser()
	id, csrf := nb.loginPage(webReq())
	if st, out := nb.call("POST", "/api/v1/interactions/"+id+"/password", csrf, map[string]any{"email": "nobody@example.com", "password": strongPW}); st != 401 || out.Error != "invalid_credentials" {
		t.Errorf("unknown account: %d %v", st, out)
	}
	for range 3 {
		attempt("wrong wrong wrong")
	}
	// Paused: even the right password is refused, with the same answer as a wrong one (so
	// the response doesn't reveal that the account exists).
	if st, out := attempt(strongPW); st != 401 || out.Error != "invalid_credentials" {
		t.Errorf("after 5 failures the right password should be refused like a wrong one: %d %v", st, out)
	}
}

func TestSignupModes(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "local: {signup: invite}\n")
	b := e.browser()
	id, csrf := b.loginPage(webReq())
	if st, out := b.call("POST", "/api/v1/interactions/"+id+"/signup", csrf, map[string]any{"email": "x@example.com", "password": strongPW}); st != 403 || out.Error != "signup_closed" {
		t.Errorf("invite-only: %d %v", st, out)
	}
	e = newEnv(t, "local: {signup: domains, signup_domains: [example.com]}\nsmtp: {host: mail.test, from: g@example.com}\n")
	b = e.browser()
	id, csrf = b.loginPage(webReq())
	if st, out := b.call("POST", "/api/v1/interactions/"+id+"/signup", csrf, map[string]any{"email": "x@other.com", "password": strongPW}); st != 403 || out.Error != "domain_not_allowed" {
		t.Errorf("wrong domain: %d %v", st, out)
	}
	if st, _ := b.call("POST", "/api/v1/interactions/"+id+"/signup", csrf, map[string]any{"email": "x@example.com", "password": strongPW}); st != 200 {
		t.Errorf("allowed domain: %d", st)
	}
	// Without smtp, open sign-up signs in at once (email unverified).
	e = newEnv(t, "local: {signup: open}\n")
	b = e.browser()
	a := webReq()
	id, csrf = b.loginPage(a)
	st, out := b.call("POST", "/api/v1/interactions/"+id+"/signup", csrf, map[string]any{"email": "y@example.com", "password": strongPW})
	if st != 200 {
		t.Fatalf("%d %v", st, out)
	}
	tok := b.finish(out, a)
	if v := idtClaims(t, tok.IDToken).EmailVerified; v != nil && *v {
		t.Error("unverified email presented as verified")
	}
}

func TestInviteAndAdminLinks(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "local: {signup: invite}\n") // no smtp: links are handed over
	ctx := context.Background()
	u, link, emailed, err := e.gh.Invite(ctx, "new@example.com", "New Person")
	if err != nil || emailed || !strings.Contains(link, "/ui/reset#token=") {
		t.Fatalf("invite %v %q %v", err, link, emailed)
	}
	b := e.browser()
	tok := link[strings.Index(link, "#token=")+7:]
	if st, out := b.send("/api/v1/links/inspect", map[string]any{"token": tok}); st != 200 || as[apiLinkInfo](out).Kind != "invite" || as[apiLinkInfo](out).Email != "new@example.com" {
		t.Errorf("inspect %d %v", st, out)
	}
	// The public endpoints refuse requests without the UI's header (cross-site forms).
	req, _ := http.NewRequest("POST", e.issuer+"/api/v1/password/reset", strings.NewReader(`{"token":"`+tok+`","password":"`+strongPW+`"}`))
	if res, _ := b.c.Do(req); res.StatusCode != 403 {
		t.Errorf("reset without X-Gatehouse: %d", res.StatusCode)
	}
	if st, out := b.send("/api/v1/password/reset", map[string]any{"token": tok, "password": strongPW}); st != 200 {
		t.Fatalf("accept invite %d %v", st, out)
	}
	if st, _ := b.send("/api/v1/password/reset", map[string]any{"token": tok, "password": strongPW}); st != 404 {
		t.Error("invite link reused")
	}
	tokens := b.passwordLogin("new@example.com", strongPW)
	if atClaims(t, tokens.AccessToken).Subject != u.ID {
		t.Error("sub")
	}
	// An admin reset link replaces the password and signs out every session.
	link, err = e.gh.ResetLink(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	tok = link[strings.Index(link, "#token=")+7:]
	if st, _ := b.send("/api/v1/password/reset", map[string]any{"token": tok, "password": "another long password"}); st != 200 {
		t.Fatal("reset")
	}
	if st, _ := b.call("GET", "/api/v1/account", "", nil); st != 401 {
		t.Errorf("session survived a password reset: %d", st)
	}
	b.passwordLogin("new@example.com", "another long password")
}

func TestForgotPassword(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML)
	b := e.browser()
	b.signup("sam@example.com")
	other := e.browser()
	if st, out := other.send("/api/v1/password/forgot", map[string]any{"email": "nobody@example.com"}); st != 200 || !as[apiEmailSent](out).Email {
		t.Errorf("unknown address: %d %v", st, out)
	}
	if st, _ := other.send("/api/v1/password/forgot", map[string]any{"email": "sam@example.com"}); st != 200 {
		t.Fatal("forgot")
	}
	tok := linkToken(t, e.mail.waitFor(t, "sam@example.com", "Reset your password").Body)
	if st, _ := other.send("/api/v1/password/reset", map[string]any{"token": tok, "password": "new long password here"}); st != 200 {
		t.Fatal("reset")
	}
	e.mail.waitFor(t, "sam@example.com", "password was changed")
	if st, _ := b.call("GET", "/api/v1/account", "", nil); st != 401 {
		t.Error("old session survived the reset")
	}
	other.passwordLogin("sam@example.com", "new long password here")
}

func account(t *testing.T, b *browser) apiAccountPage {
	t.Helper()
	st, out := b.call("GET", "/api/v1/account", "", nil)
	if st != 200 {
		t.Fatalf("account %d %v", st, out)
	}
	// Lists are never null: the UI reads .length on them. (Every member is checked, so
	// they are taken by name, not through the struct.)
	var page struct {
		Members  map[string]json.RawMessage
		Security map[string]json.RawMessage `json:"security"`
	}
	out.into(&page.Members)
	out.into(&page)
	for _, m := range []map[string]json.RawMessage{page.Members, page.Security} {
		for k, v := range m {
			if string(v) == "null" {
				t.Errorf("account field %q is null", k)
			}
		}
	}
	return as[apiAccountPage](out)
}

type totpSetup struct {
	Secret string `json:"secret"`
	URI    string `json:"uri"`
}

func TestTOTPAndRecoveryCodes(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML)
	b := e.browser()
	b.signup("tia@example.com")
	csrf := account(t, b).CSRF

	st, out := b.call("POST", "/api/v1/account/totp", csrf, nil)
	setup := as[totpSetup](out)
	if st != 200 || !strings.HasPrefix(setup.URI, "otpauth://totp/") {
		t.Fatalf("setup %d %v", st, out)
	}
	secret, _ := otp.Decode(setup.Secret)
	if st, _ := b.call("POST", "/api/v1/account/totp/confirm", csrf, map[string]any{"code": "000000"}); st != 401 {
		t.Errorf("wrong code confirmed: %d", st)
	}
	now := time.Now()
	st, out = b.call("POST", "/api/v1/account/totp/confirm", csrf, map[string]any{"code": otp.Code(secret, now.Unix()/30)})
	var codes []string
	if rc := as[apiRecoveryCodes](out).RecoveryCodes; rc != nil {
		codes = *rc
	}
	if st != 200 || len(codes) != 10 {
		t.Fatalf("confirm %d %v", st, out)
	}
	sec := account(t, b).Security
	if !sec.TOTP || sec.RecoveryCodesLeft != 10 {
		t.Errorf("security %+v", sec)
	}

	// Password sign-in now asks for the second factor.
	b2 := e.browser()
	a := webReq()
	id, icsrf := b2.loginPage(a)
	_, out = b2.call("POST", "/api/v1/interactions/"+id+"/password", icsrf, map[string]any{"email": "tia@example.com", "password": strongPW})
	if out.Stage != "mfa" {
		t.Fatalf("expected mfa, got %v", out)
	}
	// The code used to confirm enrolment can't be replayed.
	if st, _ := b2.call("POST", "/api/v1/interactions/"+id+"/mfa", icsrf, map[string]any{"method": "totp", "code": otp.Code(secret, now.Unix()/30)}); st != 401 {
		t.Errorf("TOTP code replayed: %d", st)
	}
	st, out = b2.call("POST", "/api/v1/interactions/"+id+"/mfa", icsrf, map[string]any{"method": "totp", "code": otp.Code(secret, now.Unix()/30+1)})
	if st != 200 {
		t.Fatalf("totp %d %v", st, out)
	}
	tok := b2.finish(out, a)
	if amr := idtClaims(t, tok.IDToken).AMR; len(amr) != 3 || amr[1] != "otp" {
		t.Errorf("amr %v", amr)
	}
	// The access token carries the same amr, and a refreshed one keeps the amr of the
	// sign-in that made the grant, so a resource server can require a second factor.
	if amr := atClaims(t, tok.AccessToken).AMR; fmt.Sprint(amr) != "[pwd otp mfa]" {
		t.Errorf("access token amr %v", amr)
	}
	st, ref := e.refreshTokens("web", tok.RefreshToken, "")
	if st != 200 {
		t.Fatalf("refresh %d %v", st, ref)
	}
	if amr := atClaims(t, ref.AccessToken).AMR; fmt.Sprint(amr) != "[pwd otp mfa]" {
		t.Errorf("refreshed access token amr %v", amr)
	}
	if amr := idtClaims(t, ref.IDToken).AMR; fmt.Sprint(amr) != "[pwd otp mfa]" {
		t.Errorf("refreshed id token amr %v", amr)
	}

	// A recovery code works once.
	b3 := e.browser()
	a = webReq()
	id, icsrf = b3.loginPage(a)
	b3.call("POST", "/api/v1/interactions/"+id+"/password", icsrf, map[string]any{"email": "tia@example.com", "password": strongPW})
	code := strings.ToUpper(codes[0])
	st, out = b3.call("POST", "/api/v1/interactions/"+id+"/mfa", icsrf, map[string]any{"method": "recovery", "code": code})
	if st != 200 {
		t.Fatalf("recovery %d %v", st, out)
	}
	b3.finish(out, a)
	b4 := e.browser()
	id, icsrf = b4.loginPage(webReq())
	b4.call("POST", "/api/v1/interactions/"+id+"/password", icsrf, map[string]any{"email": "tia@example.com", "password": strongPW})
	if st, _ := b4.call("POST", "/api/v1/interactions/"+id+"/mfa", icsrf, map[string]any{"method": "recovery", "code": code}); st != 401 {
		t.Errorf("recovery code reused: %d", st)
	}
}

func TestReauthRequired(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML)
	b := e.browser()
	b.signup("rey@example.com")
	csrf := account(t, b).CSRF
	e.cfg.Account.ReauthWindow = 0 // every sign-in is now "too old"
	st, out := b.call("POST", "/api/v1/account/totp", csrf, nil)
	if st != 401 || out.Error != "reauth_required" || !strings.HasSuffix(out.LoginURL, "/account?reauth=1") {
		t.Errorf("sensitive change without a recent sign-in: %d %v", st, out)
	}
	// Changing the name doesn't need it.
	if st, _ := b.call("PATCH", "/api/v1/account/profile", csrf, map[string]any{"name": "Rey S."}); st != 204 {
		t.Errorf("profile %d", st)
	}
	if account(t, b).Profile.Name != "Rey S." {
		t.Error("name not changed")
	}
	// ?reauth=1 shows the login page even though a session exists.
	u := b.follow(e.issuer + "/account?reauth=1")
	if u.Path != "/ui/login" {
		t.Errorf("reauth went to %s", u)
	}
}

func TestChangePasswordAndEmail(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML)
	b := e.browser()
	b.signup("cam@example.com")
	other := e.browser()
	other.passwordLogin("cam@example.com", strongPW)
	csrf := account(t, b).CSRF
	if st, _ := b.call("POST", "/api/v1/account/password", csrf, map[string]any{"current": "wrong", "new": "a brand new password"}); st != 401 {
		t.Errorf("wrong current password: %d", st)
	}
	if st, _ := b.call("POST", "/api/v1/account/password", csrf, map[string]any{"current": strongPW, "new": "a brand new password"}); st != 204 {
		t.Fatal("change password")
	}
	if st, _ := other.call("GET", "/api/v1/account", "", nil); st != 401 {
		t.Error("other sessions should end when the password changes")
	}
	if st, _ := b.call("GET", "/api/v1/account", "", nil); st != 200 {
		t.Error("this session should survive")
	}
	// Email change is confirmed at the new address.
	if st, out := b.call("POST", "/api/v1/account/email", csrf, map[string]any{"email": "cam2@example.com"}); st != 200 || !as[apiPending](out).Pending {
		t.Fatalf("email %d %v", st, out)
	}
	tok := linkToken(t, e.mail.waitFor(t, "cam2@example.com", "Confirm your new email").Body)
	if st, _ := b.send("/api/v1/email/verify", map[string]any{"token": tok}); st != 200 {
		t.Fatal("confirm email")
	}
	e.mail.waitFor(t, "cam@example.com", "email address was changed")
	p := account(t, b).Profile
	if p.Email != "cam2@example.com" || !p.EmailVerified {
		t.Errorf("profile %+v", p)
	}
	e.browser().passwordLogin("cam2@example.com", "a brand new password")
}

func TestLinkedSignIns(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML)
	b := e.browser()
	b.signup("lin@example.com")
	acc := account(t, b)
	linkable := acc.Security.Linkable
	if len(linkable) != 1 {
		t.Fatalf("linkable %v", linkable)
	}
	userID := acc.User.ID
	// Linking goes through the provider and back to the account page.
	e.idp.setUser(fakeUser{Sub: "lin-google", Email: "lin@gmail.example", Verified: true})
	u := b.link(linkable[0].ID)
	if u.Path != "/ui/account" || u.Query().Get("notice") != "linked" {
		t.Fatalf("link ended at %s", u)
	}
	ids := account(t, b).Security.Identities
	if len(ids) != 1 {
		t.Fatalf("identities %v", ids)
	}
	// Signing in with the provider now reaches the same account.
	b2 := e.browser()
	a := webReq()
	id, csrf := b2.loginPage(a)
	_ = csrf
	st, ix := b2.interaction(id)
	if st != 200 || len(ix.Providers) == 0 {
		t.Fatalf("%d %+v", st, ix)
	}
	login := ix.Providers[0].LoginURL
	u = b2.follow(login)
	code := e.codeFrom(u, a)
	_, tok := e.redeemCode(a, code)
	if atClaims(t, tok.AccessToken).Subject != userID {
		t.Error("provider sign-in reached a different account")
	}
	// A provider account can belong to one user only.
	b3 := e.browser()
	b3.signup("other@example.com")
	u = b3.link("test")
	if u.Query().Get("notice") != "already_linked" {
		t.Errorf("double link: %s", u)
	}
	// The last way to sign in can't be removed.
	csrf3 := account(t, b3).CSRF
	if st, out := b3.call("DELETE", "/api/v1/account/password", csrf3, nil); st != 409 || out.Error != "last_sign_in_method" {
		t.Errorf("removed the only sign-in method: %d %v", st, out)
	}
	// Unlinking works while a password remains.
	csrf = account(t, b).CSRF
	if st, _ := b.call("DELETE", "/api/v1/account/identities/"+ids[0].ID, csrf, nil); st != 204 {
		t.Errorf("unlink %d", st)
	}
}

func TestDeleteAccount(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML)
	b := e.browser()
	tok := b.signup("del@example.com")
	csrf := account(t, b).CSRF
	if st, _ := b.call("DELETE", "/api/v1/account", csrf, map[string]any{"confirm": "nope"}); st != 400 {
		t.Errorf("unconfirmed delete: %d", st)
	}
	if st, _ := b.call("DELETE", "/api/v1/account", csrf, map[string]any{"confirm": "del@example.com"}); st != 200 {
		t.Fatal("delete")
	}
	if st, _ := b.call("GET", "/api/v1/account", "", nil); st != 401 {
		t.Error("session survived deletion")
	}
	if st, _ := e.refreshTokens("web", tok.RefreshToken, ""); st != 400 {
		t.Error("refresh token survived deletion")
	}
	users, _ := e.store.Users(context.Background(), "del@example.com")
	if len(users) != 0 {
		t.Error("user still in the database")
	}
}

func TestPasskeys(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML+"passkeys: {enabled: true}\n")
	b := e.browser()
	b.signup("kit@example.com")
	csrf := account(t, b).CSRF
	iu, _ := url.Parse(e.issuer)
	auth := newSoftAuthenticator(t, e.issuer, iu.Hostname())

	st, opts := b.call("POST", "/api/v1/account/passkeys/begin", csrf, nil)
	if st != 200 {
		t.Fatalf("begin %d %v", st, opts)
	}
	st, out := b.call("POST", "/api/v1/account/passkeys/finish", csrf, map[string]any{"name": "Laptop", "credential": auth.create(opts)})
	if rc := as[apiRecoveryCodes](out).RecoveryCodes; st != 200 || rc == nil || len(*rc) != 10 {
		t.Fatalf("finish %d %v", st, out)
	}
	keys := account(t, b).Security.Passkeys
	if len(keys) != 1 || keys[0].Name != "Laptop" {
		t.Fatalf("passkeys %v", keys)
	}

	// Usernameless passkey sign-in.
	b2 := e.browser()
	a := webReq()
	id, icsrf := b2.loginPage(a)
	st, opts = b2.call("POST", "/api/v1/interactions/"+id+"/passkey/begin", icsrf, nil)
	if st != 200 {
		t.Fatalf("login begin %d %v", st, opts)
	}
	st, out = b2.call("POST", "/api/v1/interactions/"+id+"/passkey/finish", icsrf, auth.get(opts))
	if st != 200 {
		t.Fatalf("login finish %d %v", st, out)
	}
	tok := b2.finish(out, a)
	if amr := idtClaims(t, tok.IDToken).AMR; len(amr) == 0 || amr[0] != "hwk" {
		t.Errorf("amr %v", amr)
	}

	// A replayed assertion is refused (the challenge is single-use).
	b3 := e.browser()
	id, icsrf = b3.loginPage(webReq())
	_, opts = b3.call("POST", "/api/v1/interactions/"+id+"/passkey/begin", icsrf, nil)
	resp := auth.get(opts)
	b3.call("POST", "/api/v1/interactions/"+id+"/passkey/finish", icsrf, resp)
	if st, _ := b3.call("POST", "/api/v1/interactions/"+id+"/passkey/finish", icsrf, resp); st == 200 {
		t.Error("assertion replayed")
	}

	// As a second factor after the password.
	b5 := e.browser()
	a = webReq()
	id, icsrf = b5.loginPage(a)
	_, out = b5.call("POST", "/api/v1/interactions/"+id+"/password", icsrf, map[string]any{"email": "kit@example.com", "password": strongPW})
	if out.Stage != "mfa" {
		t.Fatalf("expected mfa: %v", out)
	}
	_, opts = b5.call("POST", "/api/v1/interactions/"+id+"/passkey/begin", icsrf, nil)
	st, out = b5.call("POST", "/api/v1/interactions/"+id+"/passkey/finish", icsrf, auth.get(opts))
	if st != 200 {
		t.Fatalf("passkey mfa %d %v", st, out)
	}
	b5.finish(out, a)
}

// link starts linking a provider the way the account page does (POST with the CSRF token).
func (b *browser) link(upstream string) *url.URL {
	b.e.t.Helper()
	csrf := account(b.e.t, b).CSRF
	st, out := b.call("POST", "/api/v1/account/link/"+upstream, csrf, nil)
	if st != 200 {
		b.e.t.Fatalf("link start %d %v", st, out)
	}
	return b.follow(out.Redirect)
}

// Linking can't be started by another site: it needs the session's CSRF token, and the old
// GET entry point is gone.
func TestLinkNeedsCSRF(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML)
	b := e.browser()
	b.signup("csrf@example.com")
	if st, _ := b.call("POST", "/api/v1/account/link/test", "", nil); st != 403 {
		t.Errorf("link without CSRF token: %d", st)
	}
	res, err := b.c.Get(e.issuer + "/account/link/test")
	if err == nil && res.Request.URL.Query().Get("notice") == "linked" {
		t.Error("GET still links a provider")
	}
	if ids := account(t, b).Security.Identities; len(ids) != 0 {
		t.Errorf("identities %v", ids)
	}
}
