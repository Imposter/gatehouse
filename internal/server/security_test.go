package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Imposter/gatehouse/internal/clientnet"
	"github.com/Imposter/gatehouse/internal/limits"
	"github.com/Imposter/gatehouse/internal/otp"
	"github.com/Imposter/gatehouse/internal/store/storetest"
)

// Regression tests for the security review of 204c27e. Each one is the review's attack,
// asserting that it now fails.

// Finding 1: getting an address's owner to click a verification link must not verify it
// on an account someone else controls.
func TestVerifyLinkNeedsTheAccount(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "local: {signup: domains, signup_domains: [example.com]}\nsmtp: {host: mail.test, from: g@example.com}\n")
	attacker := e.browser()
	id, csrf := attacker.loginPage(webReq())
	// alice@example.com gets the "admin" role in the test config.
	if st, out := attacker.call("POST", "/api/v1/interactions/"+id+"/signup", csrf, map[string]any{"email": "alice@example.com", "password": strongPW}); st != 200 {
		t.Fatalf("signup %d %v", st, out)
	}
	tok := linkToken(t, e.mail.waitFor(t, "alice@example.com", "Confirm your email").Body)
	alice := e.browser() // the real Alice, or her mail scanner: no session, not the password
	if st, out := alice.send("/api/v1/email/verify", map[string]any{"token": tok}); st != 401 {
		t.Fatalf("verified by a click: %d %v", st, out)
	}
	if st, _ := alice.send("/api/v1/email/verify", map[string]any{"token": tok, "password": "a guess at it"}); st != 401 {
		t.Fatal("verified with a wrong password")
	}
	users, _ := e.store.Users(context.Background(), "alice@example.com")
	if len(users) != 1 || users[0].EmailVerified {
		t.Errorf("address verified: %+v", users)
	}
}

func TestEmailChangeLinkNeedsTheAccount(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML)
	attacker := e.browser()
	attacker.signup("mallory@evil.test")
	csrf := account(t, attacker).CSRF
	if st, out := attacker.call("POST", "/api/v1/account/email", csrf, map[string]any{"email": "alice@example.com"}); st != 200 {
		t.Fatalf("change %d %v", st, out)
	}
	tok := linkToken(t, e.mail.waitFor(t, "alice@example.com", "Confirm your new email").Body)
	if st, _ := e.browser().send("/api/v1/email/verify", map[string]any{"token": tok}); st != 401 {
		t.Fatalf("email change confirmed without the account: %d", st)
	}
	if acc := account(t, attacker); acc.Profile.Email != "mallory@evil.test" || len(acc.Roles) != 0 {
		t.Errorf("attacker got the address: %+v %v", acc.Profile, acc.Roles)
	}
}

// Finding 4: a reset ends every grant, and removes what was set up before the address was
// confirmed.
func TestResetRemovesWhatWasSetUpBefore(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "local: {signup: open, require_verified_email: false}\nsmtp: {host: mail.test, from: g@example.com}\npasskeys: {enabled: true}\n")
	attacker := e.browser()
	a := webReq()
	id, csrf := attacker.loginPage(a)
	_, out := attacker.call("POST", "/api/v1/interactions/"+id+"/signup", csrf, map[string]any{"email": "victim@example.com", "password": strongPW})
	tok := attacker.finish(out, a)
	acsrf := account(t, attacker).CSRF
	iu, _ := url.Parse(e.issuer)
	auth := newSoftAuthenticator(t, e.issuer, iu.Hostname())
	// Review 2, N7: nothing can be added before the address is confirmed.
	if st, _ := attacker.call("POST", "/api/v1/account/passkeys/begin", acsrf, nil); st != 403 {
		t.Errorf("passkey added to an unconfirmed account: %d", st)
	}
	if st, _ := attacker.call("POST", "/api/v1/account/totp", acsrf, nil); st != 403 {
		t.Errorf("authenticator added to an unconfirmed account: %d", st)
	}
	// Pretend one was added before this rule (or by an older version).
	iuser := account(t, attacker).User.ID
	e.store.SetEmailVerified(context.Background(), iuser)
	_, opts := attacker.call("POST", "/api/v1/account/passkeys/begin", acsrf, nil)
	if st, out := attacker.call("POST", "/api/v1/account/passkeys/finish", acsrf, map[string]any{"name": "evil", "credential": auth.create(opts)}); st != 200 {
		t.Fatalf("passkey %d %v", st, out)
	}
	unverify(t, e, iuser)

	victim := e.browser()
	victim.send("/api/v1/password/forgot", map[string]any{"email": "victim@example.com"})
	reset := e.mail.waitFor(t, "victim@example.com", "Reset your password")
	if !strings.Contains(reset.Body, "expires in an hour") {
		t.Errorf("reset email should state the real lifetime: %q", reset.Body)
	}
	if st, _ := victim.send("/api/v1/password/reset", map[string]any{"token": linkToken(t, reset.Body), "password": "the victim's new password"}); st != 200 {
		t.Fatal("reset")
	}
	if st, _ := e.refreshTokens("web", tok.RefreshToken, ""); st == 200 {
		t.Error("refresh token survived the reset")
	}
	b2 := e.browser()
	id, icsrf := b2.loginPage(webReq())
	_, opts = b2.call("POST", "/api/v1/interactions/"+id+"/passkey/begin", icsrf, nil)
	if st, _ := b2.call("POST", "/api/v1/interactions/"+id+"/passkey/finish", icsrf, auth.get(opts)); st == 200 {
		t.Error("passkey added before the address was confirmed still signs in")
	}
}

// Finding 2: concurrent guesses can't get past the limit.
func TestLockoutHoldsUnderConcurrency(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML)
	e.browser().signup("race@example.com")
	const n = 40
	type prep struct {
		b        *browser
		id, csrf string
	}
	preps := make([]prep, n)
	for i := range preps {
		nb := e.browser()
		id, csrf := nb.loginPage(webReq())
		preps[i] = prep{nb, id, csrf}
	}
	var wg sync.WaitGroup
	for _, p := range preps {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p.b.call("POST", "/api/v1/interactions/"+p.id+"/password", p.csrf, map[string]any{"email": "race@example.com", "password": "wrong wrong wrong"})
		}()
	}
	wg.Wait()
	events, _ := e.store.AuditEvents(context.Background(), "login_failed", 200)
	checked := 0
	for _, ev := range events {
		if ev.Detail["reason"] == "password" {
			checked++
		}
	}
	if checked > 5 {
		t.Errorf("%d of %d concurrent guesses were checked; max_failed_logins is 5", checked, n)
	}
	// And the right password is now refused from this network.
	nb := e.browser()
	id, csrf := nb.loginPage(webReq())
	if st, _ := nb.call("POST", "/api/v1/interactions/"+id+"/password", csrf, map[string]any{"email": "race@example.com", "password": strongPW}); st == 200 {
		t.Error("signed in during the lockout")
	}
}

func TestSecondFactorGuessesAreLimited(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML)
	b := e.browser()
	b.signup("mfa@example.com")
	csrf := account(t, b).CSRF
	_, setup := b.call("POST", "/api/v1/account/totp", csrf, nil)
	secret, _ := otp.Decode(as[totpSetup](setup).Secret)
	if st, _ := b.call("POST", "/api/v1/account/totp/confirm", csrf, map[string]any{"code": otp.Code(secret, time.Now().Unix()/30)}); st != 200 {
		t.Fatal("confirm")
	}
	atk := e.browser()
	id, icsrf := atk.loginPage(webReq())
	if _, out := atk.call("POST", "/api/v1/interactions/"+id+"/password", icsrf, map[string]any{"email": "mfa@example.com", "password": strongPW}); out.Stage != "mfa" {
		t.Fatal(out)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	checked := 0
	for i := range 100 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			code := []byte("000000")
			for j, v := 5, i; j >= 0; j, v = j-1, v/10 {
				code[j] = byte('0' + v%10)
			}
			if st, _ := atk.call("POST", "/api/v1/interactions/"+id+"/mfa", icsrf, map[string]any{"method": "totp", "code": string(code)}); st == 401 {
				mu.Lock()
				checked++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if checked > 5 {
		t.Errorf("%d concurrent code guesses were checked; max_failed_logins is 5", checked)
	}
}

// Finding 6: a paused account answers like an unknown one.
func TestLockoutDoesNotRevealAccounts(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML)
	e.browser().signup("vic@example.com")
	try := func(email string) (int, any) {
		nb := e.browser()
		id, csrf := nb.loginPage(webReq())
		st, out := nb.call("POST", "/api/v1/interactions/"+id+"/password", csrf, map[string]any{"email": email, "password": "wrong wrong wrong"})
		return st, out.Error
	}
	for range 6 {
		try("vic@example.com")
	}
	st1, e1 := try("vic@example.com")
	st2, e2 := try("nobody@example.com")
	if st1 != st2 || e1 != e2 {
		t.Errorf("paused account %d %v, unknown account %d %v", st1, e1, st2, e2)
	}
}

// Finding 7: a taken address costs as much as a new one at sign-up.
func TestSignupTimingIsEven(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML)
	e.browser().signup("exists@example.com")
	measure := func(email string) time.Duration {
		nb := e.browser()
		id, csrf := nb.loginPage(webReq())
		start := time.Now()
		nb.call("POST", "/api/v1/interactions/"+id+"/signup", csrf, map[string]any{"email": email, "password": strongPW})
		return time.Since(start)
	}
	var taken, fresh []time.Duration
	for i := range 6 {
		taken = append(taken, measure("exists@example.com"))
		fresh = append(fresh, measure("new"+string(rune('a'+i))+"@example.com"))
	}
	med := func(d []time.Duration) time.Duration {
		sort.Slice(d, func(i, j int) bool { return d[i] < d[j] })
		return d[len(d)/2]
	}
	if med(taken)*3 < med(fresh) {
		t.Errorf("taken address answers much faster: %v vs %v", med(taken), med(fresh))
	}
}

// Finding 14: unlinking the identity an account was created with doesn't break that
// provider account.
func TestUnlinkedIdentityCanSignInAgain(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML)
	b := e.browser()
	a := webReq()
	id, _ := b.loginPage(a)
	_, ix := b.interaction(id)
	e.codeFrom(b.follow(ix.Providers[0].LoginURL), a)
	acc := account(t, b)
	csrf := acc.CSRF
	first := acc.User.ID
	if st, out := b.call("POST", "/api/v1/account/password", csrf, map[string]any{"new": strongPW}); st != 204 {
		t.Fatalf("set password %d %v", st, out)
	}
	ids := account(t, b).Security.Identities
	if st, _ := b.call("DELETE", "/api/v1/account/identities/"+ids[0].ID, csrf, nil); st != 204 {
		t.Fatal("unlink")
	}
	nb := e.browser()
	a2 := webReq()
	id, _ = nb.loginPage(a2)
	_, ix = nb.interaction(id)
	u := nb.follow(ix.Providers[0].LoginURL)
	_, tok := e.redeemCode(a2, e.codeFrom(u, a2))
	if sub := atClaims(t, tok.AccessToken).Subject; sub == first || sub == "" {
		t.Errorf("unlinked provider account reached the old account (%v)", sub)
	}
}

// Finding 9: a provider can't move an account onto an address another account uses.
func TestUpstreamEmailCannotCollide(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML)
	victim := e.browser()
	victim.signup("victim@example.com")
	victimID := account(t, victim).User.ID
	signIn := func() {
		b := e.browser()
		a := webReq()
		id, _ := b.loginPage(a)
		_, ix := b.interaction(id)
		e.codeFrom(b.follow(ix.Providers[0].LoginURL), a)
	}
	e.idp.setUser(fakeUser{Sub: "mallory-sub", Email: "mallory@example.com", Verified: true})
	signIn()
	e.idp.setUser(fakeUser{Sub: "mallory-sub", Email: "victim@example.com", Verified: true})
	signIn()
	users, _ := e.store.Users(context.Background(), "victim@example.com")
	if len(users) != 1 || users[0].ID != victimID {
		t.Errorf("accounts with the victim's address: %d", len(users))
	}
}

// Finding 3: rate limits group IPv6 clients by /64.
func TestSourceKeyGroupsIPv6Networks(t *testing.T) {
	if clientnet.Source("2001:db8:1:2::5") != clientnet.Source("2001:db8:1:2:ffff::9") {
		t.Error("one /64 should be one source")
	}
	if clientnet.Source("2001:db8:1:2::5") == clientnet.Source("2001:db8:1:3::5") {
		t.Error("different /64s should differ")
	}
	if clientnet.Source("::ffff:192.0.2.7") != "192.0.2.7" || clientnet.Source("192.0.2.7") != "192.0.2.7" {
		t.Error("IPv4")
	}
	l := limits.NewLimiter(2)
	allowed := 0
	for i := range 100 {
		key := clientnet.Source(fmt.Sprintf("2001:db8:1:2::%x", i+1))
		if l.Allow(key) {
			allowed++
		}
	}
	if allowed > 2 {
		t.Errorf("%d requests from one /64 allowed at 2 per minute", allowed)
	}
}

// Finding 12: the email is in the access token only with the email scope, and userinfo
// refuses tokens meant for a resource server.
func TestAccessTokenEmailNeedsScope(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a := &authReq{clientID: claudeWebCIMD, redirect: "https://claude.ai/api/mcp/auth_callback", resource: resourceURL, scope: "mcp:tools"}
	tok := e.browser().loginTokens(a)
	if at := atClaims(t, tok.AccessToken); at.Email != "" {
		t.Errorf("email without the email scope: %v", at)
	}
	tok = e.browser().loginTokens(&authReq{clientID: "web", redirect: webRedirect, scope: "openid email"})
	if at := atClaims(t, tok.AccessToken); at.Email != "alice@example.com" {
		t.Errorf("email scope granted but no email: %v", at)
	}
	req, _ := http.NewRequest("GET", e.issuer+"/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	if res, _ := http.DefaultClient.Do(req); res.StatusCode != 200 {
		t.Errorf("userinfo with the client's own token: %d", res.StatusCode)
	}
}

// Findings 11 and info: DCR is capped atomically. (Review 2, N9: at the cap, never-used
// clients make room, so the count stays at the cap however many register.)
func TestDCRCap(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "dcr: {enabled: true, max_clients: 4}\n")
	burst := func() (created, kept int) {
		var ids []string
		var mu sync.Mutex
		var wg sync.WaitGroup
		for range 10 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				res, err := http.Post(e.issuer+"/register", "application/json", strings.NewReader(`{"redirect_uris":["http://127.0.0.1/cb"],"client_name":"Claude"}`))
				if err == nil && res.StatusCode == 201 {
					var out dcrResponse
					json.NewDecoder(res.Body).Decode(&out)
					mu.Lock()
					ids = append(ids, out.ClientID)
					mu.Unlock()
				}
			}()
		}
		wg.Wait()
		for _, id := range ids {
			if _, err := e.store.DCRClient(context.Background(), id); err == nil {
				kept++
				e.store.DCRClientUsed(context.Background(), id)
			}
		}
		return len(ids), kept
	}
	// Review 3, R5 and review 4, F5: clients within their grace period are never evicted,
	// and unused clients may fill only half the table, so a burst gets 2 of 4.
	if created, kept := burst(); created != 2 || kept != 2 {
		t.Errorf("%d registered, %d kept with max_clients 4", created, kept)
	}
	// Those were used; the next burst fills the rest of the table.
	if created, kept := burst(); created != 2 || kept != 2 {
		t.Errorf("second burst: %d registered, %d kept", created, kept)
	}
	// With every client used, the cap holds.
	res, _ := http.Post(e.issuer+"/register", "application/json", strings.NewReader(`{"redirect_uris":["http://127.0.0.1/cb"],"client_name":"Claude"}`))
	if res.StatusCode != 400 {
		t.Errorf("registration past a cap of used clients: %d", res.StatusCode)
	}
}

// Info: the database is readable by its owner only.
func TestDatabaseFileMode(t *testing.T) {
	if storetest.Postgres() {
		t.Skip("a SQLite file's mode; PostgreSQL keeps its own files")
	}
	t.Parallel()
	e := newEnv(t)
	fi, err := os.Stat(filepath.Join(filepath.Dir(e.cfg.Database), "gh.db")) // the harness's database
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("database mode %v", fi.Mode().Perm())
	}
}

// From the review's soundness checks: kept so they stay true.

func TestRefreshRace(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tok := e.browser().loginTokens(&authReq{clientID: "web", redirect: webRedirect, scope: "openid offline_access"})
	rt := tok.RefreshToken
	var wg sync.WaitGroup
	var mu sync.Mutex
	var winners []string
	for range 25 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if st, out := e.refreshTokens("web", rt, ""); st == 200 {
				mu.Lock()
				winners = append(winners, out.RefreshToken)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if len(winners) > 1 {
		t.Fatalf("%d concurrent refreshes succeeded with one token", len(winners))
	}
	for _, w := range winners {
		if st, _ := e.refreshTokens("web", w, ""); st == 200 {
			t.Fatal("family not revoked after concurrent reuse")
		}
	}
}

func TestClientIPFromProxies(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "trusted_proxies: [10.0.0.0/8]\n")
	cases := []struct{ remote, xff, want string }{
		{"203.0.113.9:1", "1.2.3.4", "203.0.113.9"},
		{"10.0.0.1:1", "6.6.6.6, 198.51.100.7", "198.51.100.7"},
		{"10.0.0.1:1", "198.51.100.7, 10.0.0.2", "198.51.100.7"},
		{"10.0.0.1:1", "6.6.6.6, garbage", "10.0.0.1"},
		{"10.0.0.1:1", "", "10.0.0.1"},
	}
	for _, c := range cases {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c.remote
		if c.xff != "" {
			r.Header.Set("X-Forwarded-For", c.xff)
		}
		if got := e.gh.clientIP(r); got != c.want {
			t.Errorf("%v: got %s want %s", c, got, c.want)
		}
	}
}

func TestRedirectMatchingTricks(t *testing.T) {
	for _, b := range []string{
		"http://127.0.0.1:8080@evil.test/callback", "http://127.0.0.1.evil.test/callback", "http://127.0.0.1:8080/callback/../x",
		"http://127.0.0.1:8080/callback?x=1", "http://127.0.0.1:8080/callback#f", "http://localhost:8080/callback",
		"https://127.0.0.1:8080/callback", "http://[::1]:8080/callback", "http://127.0.0.1:8080\\@evil.test/callback",
		"http://evil.test#@127.0.0.1/callback", "http://127.0.0.1:8080/callback%2f", "//127.0.0.1/callback",
	} {
		if redirectMatches(b, "http://127.0.0.1/callback") {
			t.Errorf("matched %q", b)
		}
	}
	if !redirectMatches("http://127.0.0.1:51234/callback", "http://127.0.0.1/callback") {
		t.Error("loopback port should match")
	}
	if redirectMatches("https://app.example.com:444/callback", "https://app.example.com/callback") {
		t.Error("https port must not float")
	}
}

// The authorization response goes to the registered URI as registered: only a loopback
// port comes from the request, and it is read as a number.
func TestRegisteredRedirect(t *testing.T) {
	c := &client{RedirectURIs: []string{"https://app.example.com/cb", "http://127.0.0.1/callback", "http://[::1]/cb"}}
	for requested, want := range map[string]string{
		"https://app.example.com/cb":      "https://app.example.com/cb",
		"http://127.0.0.1/callback":       "http://127.0.0.1/callback",
		"http://127.0.0.1:51234/callback": "http://127.0.0.1:51234/callback",
		"http://[::1]:8080/cb":            "http://[::1]:8080/cb",
		"http://[::1]/cb":                 "http://[::1]/cb",
		"http://127.0.0.1:0080/callback":  "http://127.0.0.1:80/callback",
	} {
		if got, ok := c.registeredRedirect(requested); !ok || got != want {
			t.Errorf("registeredRedirect(%q) = %q, %v; want %q", requested, got, ok, want)
		}
	}
	for _, bad := range []string{"https://app.example.com/cb/", "http://127.0.0.1:99999/callback", "http://127.0.0.1:0/callback", "http://127.0.0.1:+80/callback", ""} {
		if got, ok := c.registeredRedirect(bad); ok {
			t.Errorf("registeredRedirect(%q) = %q; want no match", bad, got)
		}
	}
}

// unverify marks a user's address unconfirmed (a state the API no longer allows).
func unverify(t *testing.T, e *env, userID string) {
	execDB(t, e, `UPDATE users SET email_verified = ? WHERE id = ?`, false, userID)
}

// execDB runs a statement on the harness's database, for setting up states the API doesn't
// produce (old data, the passage of time). Write it in portable SQL with ? placeholders.
func execDB(t *testing.T, e *env, query string, args ...any) {
	t.Helper()
	if err := e.store.DB().Exec(query, args...).Error; err != nil {
		t.Fatal(err)
	}
}
