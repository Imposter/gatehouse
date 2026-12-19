package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/store"
)

// consoleYAML has a console user of each level, and lets the admin impersonate.
const consoleYAML = `admin+:
  console:
    access: {emails: [alice@example.com]}
    operators: {emails: [olive@example.com]}
    viewers: {emails: [vic@example.com]}
    require_mfa: false
    impersonation: {access: {emails: [alice@example.com]}}
`

// consoleBrowser is a browser signed in to the console.
type consoleBrowser struct {
	*browser
	csrf string
	user string // the user's ID
}

// consoleLogin signs the fake provider's user u in through /admin/login.
func (e *env) consoleLogin(u fakeUser) *consoleBrowser {
	e.t.Helper()
	e.idp.setUser(u)
	b := e.browser()
	next := e.issuer + "/admin/login"
	for range 20 {
		res := b.get(next)
		if res.StatusCode != http.StatusFound && res.StatusCode != http.StatusSeeOther {
			e.t.Fatalf("GET %s: %d", next, res.StatusCode)
		}
		loc, _ := res.Request.URL.Parse(res.Header.Get("Location"))
		if loc.String() == e.issuer+"/admin/" {
			cb := &consoleBrowser{browser: b}
			st, sess := cb.session()
			if st == 200 {
				cb.csrf, cb.user = sess.CSRF, sess.User.ID
			}
			return cb
		}
		next = loc.String()
	}
	e.t.Fatal("too many redirects")
	return nil
}

func person(name string) fakeUser {
	return fakeUser{Sub: name + "-sub", Email: name + "@example.com", Name: name, Verified: true}
}

// session is the console's first call (no CSRF token yet, the UI's header).
func (b *consoleBrowser) session() (int, consoleSession) {
	req, _ := http.NewRequest("GET", b.e.issuer+"/admin/api/v1/console/session", nil)
	req.Header.Set("X-Gatehouse", "1")
	res, err := b.c.Do(req)
	if err != nil {
		b.e.t.Fatal(err)
	}
	var s consoleSession
	out := readReply(b.e.t, res)
	if res.StatusCode == 200 {
		out.into(&s)
	}
	return res.StatusCode, s
}

// admin calls the admin API from the console.
func (b *consoleBrowser) admin(method, path string, body any) (int, reply) {
	return b.call(method, "/admin/api/v1"+path, b.csrf, body)
}

func (e *env) userID(email string) string {
	e.t.Helper()
	list, err := e.store.Users(e.ctx(), email)
	if err != nil || len(list) != 1 {
		e.t.Fatalf("user %s: %v %v", email, list, err)
	}
	return list[0].ID
}

func TestConsoleAuthorizationMatrix(t *testing.T) {
	t.Parallel()
	e := newEnv(t, consoleYAML)
	admin := e.consoleLogin(person("alice"))
	operator := e.consoleLogin(person("olive"))
	viewer := e.consoleLogin(person("vic"))
	nobody := e.consoleLogin(person("bob"))
	target := e.userID("bob@example.com")
	if admin.csrf == "" || operator.csrf == "" || viewer.csrf == "" {
		t.Fatal("console sessions not established")
	}
	if st, s := admin.session(); st != 200 || s.Level != "admin" || !s.Impersonate {
		t.Errorf("admin session %d %+v", st, s)
	}
	if st, s := operator.session(); st != 200 || s.Level != "operator" || s.Impersonate {
		t.Errorf("operator session %d %+v", st, s)
	}
	if st, _ := nobody.session(); st != 403 {
		t.Errorf("a user without a console rule: %d", st)
	}
	client := config.Client{ID: "c1", RedirectURIs: []string{"https://c1.example.com/cb"}, Access: &config.Access{AnyUser: true}}
	type call struct {
		method, path string
		body         any
	}
	calls := map[string]call{
		"list users":    {"GET", "/users", nil},
		"audit":         {"GET", "/audit", nil},
		"settings":      {"GET", "/settings", nil},
		"features":      {"GET", "/features", nil},
		"stats":         {"GET", "/stats", nil},
		"instances":     {"GET", "/instances", nil},
		"disable":       {"POST", "/users/" + target + "/disable", nil},
		"reset mfa":     {"POST", "/users/" + target + "/reset-mfa", nil},
		"create client": {"POST", "/clients", client},
		"create group":  {"POST", "/groups", adminGroupBody{Name: "g1"}},
	}
	allowed := map[string][]string{ // who may: v(iewer), o(perator), a(dmin)
		"list users": {"v", "o", "a"}, "audit": {"v", "o", "a"}, "settings": {"v", "o", "a"}, "features": {"v", "o", "a"}, "stats": {"v", "o", "a"},
		"instances": {"v", "o", "a"},
		"disable":   {"o", "a"}, "reset mfa": {"o", "a"}, "create client": {"a"}, "create group": {"a"},
	}
	who := map[string]*consoleBrowser{"v": viewer, "o": operator, "a": admin}
	for _, level := range []string{"v", "o", "a"} {
		for name, c := range calls {
			st, out := who[level].admin(c.method, c.path, c.body)
			want := false
			for _, l := range allowed[name] {
				want = want || l == level
			}
			if ok := st >= 200 && st < 300; ok != want {
				t.Errorf("%s %s: %d %v (allowed %v)", level, name, st, out, want)
			}
			if !want && (st != 403 || out.Error != "forbidden") {
				t.Errorf("%s %s refused with %d %v, want 403 forbidden", level, name, st, out)
			}
		}
	}
	// The token may do everything; a wrong one nothing.
	for name, c := range calls {
		if c.method == "POST" && name == "create client" {
			c.body = config.Client{ID: "c2", RedirectURIs: []string{"https://c2.example.com/cb"}, Access: &config.Access{AnyUser: true}}
		}
		if name == "create group" {
			c.body = adminGroupBody{Name: "g2"}
		}
		if st, out := e.admin(c.method, c.path, c.body); st < 200 || st >= 300 {
			t.Errorf("token %s: %d %v", name, st, out)
		}
	}
	req, _ := http.NewRequest("GET", e.issuer+"/admin/api/v1/users", nil)
	req.Header.Set("Authorization", "Bearer wrong")
	if res, _ := http.DefaultClient.Do(req); res.StatusCode != 401 {
		t.Errorf("wrong token: %d", res.StatusCode)
	}
	// A bearer header that fails is not saved by a console cookie.
	req, _ = http.NewRequest("GET", e.issuer+"/admin/api/v1/users", nil)
	req.Header.Set("Authorization", "Bearer wrong")
	req.Header.Set("X-CSRF-Token", admin.csrf)
	if res, _ := admin.c.Do(req); res.StatusCode != 401 {
		t.Errorf("wrong token with a console session: %d", res.StatusCode)
	}
	// Without the CSRF token, or from another site, nothing; without a session, sign in.
	if st, out := admin.call("GET", "/admin/api/v1/users", "", nil); st != 403 || out.Error != "csrf" {
		t.Errorf("no CSRF token: %d %v", st, out)
	}
	req, _ = http.NewRequest("GET", e.issuer+"/admin/api/v1/users", nil)
	req.Header.Set("X-CSRF-Token", admin.csrf)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	if res, _ := admin.c.Do(req); res.StatusCode != 403 {
		t.Errorf("cross-site: %d", res.StatusCode)
	}
	if st, out := e.browser().call("GET", "/admin/api/v1/users", "x", nil); st != 401 || out.Error != "login_required" || !strings.HasSuffix(out.LoginURL, "/admin/login") {
		t.Errorf("no session: %d %v", st, out)
	}
	// Sensitive changes need a recent sign-in; reading doesn't.
	e.cfg.Admin.Console.ReauthWindow = 1
	if st, out := admin.admin("POST", "/clients", config.Client{ID: "c3"}); st != 401 || out.Error != "reauth_required" || !strings.HasSuffix(out.LoginURL, "/admin/login?reauth=1") {
		t.Errorf("stale sign-in: %d %v", st, out)
	}
	if st, _ := admin.admin("GET", "/users", nil); st != 200 {
		t.Errorf("reading with a stale sign-in: %d", st)
	}
	// Changes name the console user in the audit log.
	ev := as[struct {
		Events []*store.AuditEvent `json:"events"`
	}](e.mustAdmin(200, "GET", "/audit?event=user_disabled", nil))
	by := map[any]bool{}
	for _, x := range ev.Events {
		by[x.Detail["by"]] = true
	}
	if !by["admin:"+admin.user] || !by["admin:"+operator.user] || !by["admin"] {
		t.Errorf("audit names %v", by)
	}
}

func TestConsoleRequiresMFA(t *testing.T) {
	t.Parallel()
	e := newEnv(t, strings.Replace(consoleYAML, "require_mfa: false", "require_mfa: true", 1))
	b := e.consoleLogin(person("alice")) // a provider sign-in: no second factor here
	if st, _ := b.session(); st != 403 {
		t.Errorf("without a second factor: %d", st)
	}
	req, _ := http.NewRequest("GET", e.issuer+"/admin/api/v1/console/session", nil)
	req.Header.Set("X-Gatehouse", "1")
	res, _ := b.c.Do(req)
	if out := readReply(t, res); out.Error != "mfa_required" || !strings.HasSuffix(out.LoginURL, "/admin/login?reauth=1") {
		t.Errorf("without a second factor: %v", out)
	}
}

func TestConsolePageAndSettings(t *testing.T) {
	t.Parallel()
	e := newEnv(t, consoleYAML+"smtp: {host: mail.test, from: id@example.com, password: hunter2-smtp}\n")
	res, err := http.Get(e.issuer + "/admin/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || !strings.Contains(string(body), "<html") || !strings.HasPrefix(res.Header.Get("Content-Security-Policy"), "default-src 'none'; script-src 'self'; style-src 'self' 'nonce-") {
		t.Errorf("console page %d %q %q", res.StatusCode, body, res.Header.Get("Content-Security-Policy"))
	}
	if res, _ := http.Get(e.issuer + "/admin/assets/app-1.js"); res.StatusCode != 200 {
		t.Errorf("console asset %d", res.StatusCode)
	}
	if res, _ := http.Get(e.issuer + "/admin/assets/inter-1.woff2"); res.StatusCode != 200 || res.Header.Get("Content-Type") != "font/woff2" {
		t.Errorf("console font %d %q", res.StatusCode, res.Header.Get("Content-Type"))
	}
	out := e.mustAdmin(200, "GET", "/settings", nil)
	var s struct {
		YAML string `json:"yaml"`
	}
	out.into(&s)
	if strings.Contains(s.YAML, "hunter2") || strings.Contains(s.YAML, "upstream-secret") || strings.Contains(s.YAML, "sha256:") || !strings.Contains(s.YAML, "[redacted]") || !strings.Contains(s.YAML, "issuer:") {
		t.Errorf("settings view:\n%s", s.YAML)
	}
}

// impersonation is the part of the account page about an impersonation.
type impersonationView struct {
	Impersonation *apiImpersonation `json:"impersonation"`
	CSRF          string            `json:"csrf"`
}

func TestImpersonation(t *testing.T) {
	t.Parallel()
	e := newEnv(t, consoleYAML+"smtp: {host: mail.test, from: id@example.com}\n")
	e.consoleLogin(person("bob")) // bob has an account
	e.consoleLogin(person("vic"))
	bob, vic := e.userID("bob@example.com"), e.userID("vic@example.com")
	admin := e.consoleLogin(person("alice"))
	operator := e.consoleLogin(person("olive"))
	reason := impersonateBody{Reason: "ticket 42: can't see the dashboard"}

	// Who and how.
	if st, out := operator.admin("POST", "/users/"+bob+"/impersonate", reason); st != 403 || out.Error != "forbidden" {
		t.Errorf("without the permission: %d %v", st, out)
	}
	if st, out := e.admin("POST", "/users/"+bob+"/impersonate", reason); st != 400 || out.Error != "console_only" {
		t.Errorf("with the token: %d %v", st, out)
	}
	if st, out := admin.admin("POST", "/users/"+bob+"/impersonate", impersonateBody{Reason: "x"}); st != 400 || out.Error != "invalid_reason" {
		t.Errorf("no real reason: %d %v", st, out)
	}
	if st, out := admin.admin("POST", "/users/"+vic+"/impersonate", reason); st != 403 || out.Error != "target_is_admin" {
		t.Errorf("a console user: %d %v", st, out)
	}
	st, out := admin.admin("POST", "/users/"+bob+"/impersonate", reason)
	if st != 200 || !strings.HasSuffix(out.Redirect, "/ui/account") {
		t.Fatalf("impersonate: %d %v", st, out)
	}
	e.mail.waitFor(t, "bob@example.com", "signed in to your account")

	// The browser is bob's now, with a banner, and no way to his security settings.
	st, page := admin.call("GET", "/api/v1/account", "", nil)
	view := as[impersonationView](page)
	if st != 200 || view.Impersonation == nil || !strings.Contains(view.Impersonation.Admin, "alice@example.com") {
		t.Fatalf("account page %d %v", st, page)
	}
	if acc := as[apiAccountPage](page); acc.User.ID != bob {
		t.Fatalf("signed in as %s, want bob", acc.User.ID)
	}
	if _, cfgPage := admin.call("GET", "/api/v1/config", "", nil); as[apiUIConfig](cfgPage).Impersonation == nil {
		t.Error("no banner in the UI config")
	}
	for _, c := range []struct{ method, path string }{{"POST", "/api/v1/account/totp"}, {"DELETE", "/api/v1/account"}, {"POST", "/api/v1/account/recovery-codes"}, {"POST", "/api/v1/account/email"}} {
		if st, out := admin.call(c.method, c.path, view.CSRF, apiOrgRoleBody{Email: "x@example.com"}); st != 403 || out.Error != "impersonating" {
			t.Errorf("%s %s while impersonating: %d %v", c.method, c.path, st, out)
		}
	}
	if st, out := admin.call("GET", "/admin/api/v1/users", view.CSRF, nil); st != 403 || out.Error != "impersonating" {
		t.Errorf("the console while impersonating: %d %v", st, out)
	}

	// Tokens issued meanwhile say who acts, and don't outlive it.
	a := &authReq{clientID: "web", redirect: webRedirect, scope: "openid email offline_access"}
	tok := admin.loginTokens(a)
	if tok.RefreshToken != "" {
		t.Error("a refresh token from an impersonation")
	}
	at, idt := atClaims(t, tok.AccessToken), idtClaims(t, tok.IDToken)
	if at.Subject != bob || at.Act == nil || at.Act.Subject != admin.user || idt.Act == nil || idt.Act.Subject != admin.user {
		t.Errorf("act claims: access %+v id %+v", at.Act, idt.Act)
	}
	if sess, _ := e.store.UserSessions(e.ctx(), bob); len(sess) == 0 || at.Expiry > maxExpiry(sess) {
		t.Errorf("token outlives the impersonation: exp %d", at.Expiry)
	}

	// Ending it returns to the console user's own session.
	st, out = admin.call("POST", "/api/v1/account/impersonation/end", view.CSRF, nil)
	if st != 200 || !strings.HasSuffix(out.Redirect, "/admin/") {
		t.Fatalf("end: %d %v", st, out)
	}
	if st, s := admin.session(); st != 200 || s.User.ID != admin.user {
		t.Errorf("back in the console: %d %+v", st, s)
	}
	events := as[struct {
		Events []*store.AuditEvent `json:"events"`
	}](e.mustAdmin(200, "GET", "/audit?user_id="+bob, nil))
	seen := map[string]bool{}
	for _, ev := range events.Events {
		seen[ev.Event] = true
		if ev.Event == "impersonation_started" && ev.Detail["reason"] != reason.Reason {
			t.Errorf("reason not audited: %v", ev.Detail)
		}
	}
	for _, want := range []string{"impersonation_started", "impersonation_token_issued", "impersonation_ended"} {
		if !seen[want] {
			t.Errorf("no %s audited (%v)", want, seen)
		}
	}
}

func maxExpiry(list []*store.Session) int64 {
	var m int64
	for _, s := range list {
		if s.ImpersonatorID != "" {
			m = max(m, s.ExpiresAt)
		}
	}
	return m
}

func TestImpersonationOffByDefault(t *testing.T) {
	t.Parallel()
	e := newEnv(t, strings.Replace(consoleYAML, "    impersonation: {access: {emails: [alice@example.com]}}\n", "", 1))
	e.consoleLogin(person("bob"))
	admin := e.consoleLogin(person("alice"))
	if st, _ := admin.admin("POST", "/users/"+e.userID("bob@example.com")+"/impersonate", impersonateBody{Reason: "ticket 42: can't see the dashboard"}); st != 404 {
		t.Errorf("impersonation without config: %d", st)
	}
	if c := e.cfg.Console(); c == nil || c.Impersonation != nil {
		t.Error(c)
	}
	_ = config.KindClient
	_ = url.Values{}
	_ = json.Valid
}
