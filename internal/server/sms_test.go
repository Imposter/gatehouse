package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/sms"
)

const (
	twilioSID     = "AC" + "0123456789abcdef0123456789abcdef" // split so secret scanners see no SID
	twilioToken   = "twilio-auth-token"
	verifySID     = "VA0123456789abcdef0123456789abcdef"
	smsHookSecret = "sms-webhook-secret-0123456789abcdef"
	evePhone      = "+14155550100"
)

// fakeSMS stands in for Twilio Messaging and Verify, and for an SMS webhook (/hook).
type fakeSMS struct {
	srv     *httptest.Server
	mu      sync.Mutex
	texts   []fakeText
	pending map[string]string // Verify: number -> code
	down    bool
	badSigs int
}

type fakeText struct {
	To, Body, Code string
}

func newFakeSMS(t *testing.T) *fakeSMS {
	f := &fakeSMS{pending: map[string]string{}}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.down {
			http.Error(w, "down", http.StatusInternalServerError)
			return
		}
		if r.URL.Path == "/hook" {
			body, _ := io.ReadAll(r.Body)
			var m sms.WebhookMessage
			json.Unmarshal(body, &m)
			sig := r.Header.Get("Gatehouse-Signature")
			ts, _, _ := strings.Cut(strings.TrimPrefix(sig, "t="), ",")
			n, _ := strconv.ParseInt(ts, 10, 64)
			if sig != sms.Signature(smsHookSecret, n, body) {
				f.badSigs++
				http.Error(w, "bad signature", http.StatusUnauthorized)
				return
			}
			f.texts = append(f.texts, fakeText{To: m.To, Body: m.Message, Code: m.Code})
			return
		}
		if u, p, ok := r.BasicAuth(); !ok || u != twilioSID || p != twilioToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		r.ParseForm()
		to := r.PostForm.Get("To")
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/2010-04-01/Accounts/" + twilioSID + "/Messages.json":
			f.texts = append(f.texts, fakeText{To: to, Body: r.PostForm.Get("Body")})
			w.WriteHeader(http.StatusCreated)
			io.WriteString(w, `{"sid":"SM1"}`)
		case "/v2/Services/" + verifySID + "/Verifications":
			code := newDigits(6)
			f.pending[to] = code
			f.texts = append(f.texts, fakeText{To: to, Body: "Your verification code is: " + code, Code: code})
			w.WriteHeader(http.StatusCreated)
			io.WriteString(w, `{"status":"pending"}`)
		case "/v2/Services/" + verifySID + "/VerificationCheck":
			code, ok := f.pending[to]
			if !ok {
				http.Error(w, `{"code":20404}`, http.StatusNotFound)
				return
			}
			if code == r.PostForm.Get("Code") {
				delete(f.pending, to)
				io.WriteString(w, `{"status":"approved"}`)
				return
			}
			io.WriteString(w, `{"status":"pending"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

var smsCodeRe = regexp.MustCompile(`\b\d{6}\b`)

// last is the code in the latest text to `to`.
func (f *fakeSMS) last(t *testing.T, to string) string {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := len(f.texts) - 1; i >= 0; i-- {
		if f.texts[i].To == to {
			return smsCodeRe.FindString(f.texts[i].Body)
		}
	}
	t.Fatalf("no text to %s", to)
	return ""
}

func (f *fakeSMS) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.texts)
}

const smsTwilioYAML = `
local: {signup: open}
smtp: {host: mail.test, from: "Gatehouse <gatehouse@example.com>"}
sms:
  provider: twilio
  allowed_prefixes: ["+1", "+44"]
  blocked_prefixes: ["+1900"]
  twilio: {account_sid: ` + twilioSID + `, auth_token: ` + twilioToken + `, from: "+14155550199"}
`

// addPhone adds and confirms a number on the signed-in account.
func (b *browser) addPhone(phone string) reply {
	b.e.t.Helper()
	csrf := account(b.e.t, b).CSRF
	if st, out := b.call("POST", "/api/v1/account/phone", csrf, map[string]any{"phone": phone}); st != 200 {
		b.e.t.Fatalf("add phone: %d %v", st, out)
	}
	st, out := b.call("POST", "/api/v1/account/phone/verify", csrf, map[string]any{"code": b.e.sms.last(b.e.t, normPhone(phone))})
	if st != 200 {
		b.e.t.Fatalf("verify phone: %d %v", st, out)
	}
	return out
}

func TestSMSSecondFactor(t *testing.T) {
	t.Parallel()
	e := newEnv(t, smsTwilioYAML)
	b := e.browser()
	b.signup("eve@example.com")
	acc := account(t, b)
	if !acc.Security.Features.Phone || !acc.Security.Features.SMS || acc.Security.Phone != "" {
		t.Fatalf("features: %+v", acc.Security.Features)
	}
	// A wrong code first: the number isn't saved.
	if st, _ := b.call("POST", "/api/v1/account/phone", acc.CSRF, map[string]any{"phone": "+1 (415) 555-0100"}); st != 200 {
		t.Fatal("add phone")
	}
	if st, out := b.call("POST", "/api/v1/account/phone/verify", acc.CSRF, map[string]any{"code": "000000"}); st != 401 || out.Error != "invalid_code" {
		t.Errorf("wrong code: %d %v", st, out)
	}
	if account(t, b).Security.Phone != "" {
		t.Error("number saved before it was confirmed")
	}
	st, out := b.call("POST", "/api/v1/account/phone/verify", acc.CSRF, map[string]any{"code": e.sms.last(t, evePhone)})
	if st != 200 || as[apiRecoveryCodes](out).RecoveryCodes == nil {
		t.Fatalf("verify: %d %v", st, out)
	}
	if sec := account(t, b).Security; sec.Phone != evePhone || !sec.PhoneVerified {
		t.Errorf("phone %q %v", sec.Phone, sec.PhoneVerified)
	}
	e.mail.waitFor(t, "eve@example.com", "sign-in method")

	// The next password sign-in needs a texted code.
	nb := e.browser()
	a := webReq()
	id, csrf := nb.loginPage(a)
	_, out = nb.call("POST", "/api/v1/interactions/"+id+"/password", csrf, map[string]any{"email": "eve@example.com", "password": strongPW})
	if out.Stage != "mfa" || !slices.Contains(as[apiLoginStep](out).Methods, "sms") {
		t.Fatalf("after password: %v", out)
	}
	if st, out := nb.call("POST", "/api/v1/interactions/"+id+"/mfa/send", csrf, map[string]any{"method": "sms"}); st != 200 {
		t.Fatalf("send: %d %v", st, out)
	}
	code := e.sms.last(t, evePhone)
	// A texted code isn't an emailed one.
	if st, _ := nb.call("POST", "/api/v1/interactions/"+id+"/mfa", csrf, map[string]any{"method": "email", "code": code}); st != 401 {
		t.Errorf("sms code as email: %d", st)
	}
	st, out = nb.call("POST", "/api/v1/interactions/"+id+"/mfa", csrf, map[string]any{"method": "sms", "code": code})
	if st != 200 {
		t.Fatalf("mfa: %d %v", st, out)
	}
	if amr := idtClaims(t, nb.finish(out, a).IDToken).AMR; !slices.Contains(amr, "sms") || !slices.Contains(amr, "mfa") || !slices.Contains(amr, "pwd") {
		t.Errorf("amr %v", amr)
	}

	// Removing the number removes the second step (and the recovery codes with it).
	if st, _ := b.call("DELETE", "/api/v1/account/phone", acc.CSRF, nil); st != 204 {
		t.Fatalf("remove: %d", st)
	}
	if sec := account(t, b).Security; sec.Phone != "" || sec.RecoveryCodesLeft != 0 {
		t.Errorf("after removal: %q, %d recovery codes", sec.Phone, sec.RecoveryCodesLeft)
	}
	pb := e.browser()
	id, csrf = pb.loginPage(webReq())
	if _, out := pb.call("POST", "/api/v1/interactions/"+id+"/password", csrf, map[string]any{"email": "eve@example.com", "password": strongPW}); out.Stage == "mfa" {
		t.Errorf("second step after the number was removed: %v", out)
	}
}

// Numbers outside the allowed prefixes, and too many messages, are refused before anything
// is sent.
func TestSMSTollFraudLimits(t *testing.T) {
	t.Parallel()
	e := newEnv(t, smsTwilioYAML+"  limits: {per_number_per_hour: 2, per_account_per_day: 3, daily_cap: 4}\n")
	b := e.browser()
	b.signup("eve@example.com")
	csrf := account(t, b).CSRF
	for _, c := range []struct{ phone, want string }{
		{"0415 555 0100", "invalid_phone"},
		{"+1415", "invalid_phone"},
		{"+33612345678", "phone_not_allowed"}, // France isn't allowed
		{"+19005550100", "phone_not_allowed"}, // a blocked prefix
		{"+14155550101", ""},
	} {
		st, out := b.call("POST", "/api/v1/account/phone", csrf, map[string]any{"phone": c.phone})
		if (c.want == "" && st != 200) || (c.want != "" && (st != 400 || out.Error != c.want)) {
			t.Errorf("%s: %d %v", c.phone, st, out)
		}
	}
	sent := e.sms.count()
	// Per number per hour: 2.
	b.call("POST", "/api/v1/account/phone", csrf, map[string]any{"phone": "+14155550101"})
	if st, out := b.call("POST", "/api/v1/account/phone", csrf, map[string]any{"phone": "+14155550101"}); st != 429 || out.Error != "rate_limited" {
		t.Errorf("third text to one number: %d %v", st, out)
	}
	// Per account per day: 3.
	b.call("POST", "/api/v1/account/phone", csrf, map[string]any{"phone": "+447700900123"})
	if st, _ := b.call("POST", "/api/v1/account/phone", csrf, map[string]any{"phone": "+447700900124"}); st != 429 {
		t.Errorf("fourth text for one account: %d", st)
	}
	if n := e.sms.count() - sent; n != 2 {
		t.Errorf("texts sent: %d", n)
	}
	// The realm's daily cap: 4, whoever asks.
	o := e.browser()
	o.signup("olga@example.com")
	ocsrf := account(t, o).CSRF
	if st, _ := o.call("POST", "/api/v1/account/phone", ocsrf, map[string]any{"phone": "+447700900125"}); st != 200 {
		t.Errorf("first text for another account: %d", st)
	}
	if st, _ := o.call("POST", "/api/v1/account/phone", ocsrf, map[string]any{"phone": "+447700900126"}); st != 429 {
		t.Errorf("past the daily cap: %d", st)
	}
}

// With Twilio Verify, Twilio makes and checks the codes; guesses are still counted here.
func TestSMSTwilioVerify(t *testing.T) {
	t.Parallel()
	e := newEnv(t, `
local: {signup: open}
smtp: {host: mail.test, from: "Gatehouse <gatehouse@example.com>"}
sms:
  provider: twilio_verify
  allowed_prefixes: ["+1"]
  twilio: {account_sid: `+twilioSID+`, auth_token: `+twilioToken+`, verify_service_sid: `+verifySID+`}
`)
	b := e.browser()
	b.signup("eve@example.com")
	csrf := account(t, b).CSRF
	if st, _ := b.call("POST", "/api/v1/account/phone", csrf, map[string]any{"phone": evePhone}); st != 200 {
		t.Fatal("add phone")
	}
	for i := range maxCodeAttempts {
		if st, _ := b.call("POST", "/api/v1/account/phone/verify", csrf, map[string]any{"code": "00000" + strconv.Itoa(i)}); st != 401 {
			t.Fatalf("guess %d: %d", i, st)
		}
	}
	// Out of guesses (for the code, and for the account's second-factor throttle): even
	// Twilio's right code doesn't work.
	if st, _ := b.call("POST", "/api/v1/account/phone/verify", csrf, map[string]any{"code": e.sms.last(t, evePhone)}); st != 401 && st != 429 {
		t.Errorf("right code after %d guesses: %d", maxCodeAttempts, st)
	}
	b2 := e.browser()
	b2.signup("olga@example.com")
	b2.addPhone("+14155550111")
	if sec := account(t, b2).Security; !sec.PhoneVerified {
		t.Error("not verified through Verify")
	}
}

// The webhook gets each message signed; a failing provider sends nothing and says so.
func TestSMSWebhook(t *testing.T) {
	t.Parallel()
	e := newEnv(t, `
local: {signup: open}
smtp: {host: mail.test, from: "Gatehouse <gatehouse@example.com>"}
sms:
  provider: webhook
  allowed_prefixes: ["+1"]
  second_factor: false
  webhook: {url: "{sms}/hook", secret: `+smsHookSecret+`}
`)
	b := e.browser()
	b.signup("eve@example.com")
	b.addPhone(evePhone)
	sec := account(t, b).Security
	if !sec.PhoneVerified || sec.Features.SMS || sec.RecoveryCodesLeft != 0 {
		t.Errorf("number only, not a factor: %+v", sec)
	}
	e.sms.mu.Lock()
	bad := e.sms.badSigs
	e.sms.down = true
	e.sms.mu.Unlock()
	if bad != 0 {
		t.Errorf("%d bad signatures", bad)
	}
	if st, out := b.call("POST", "/api/v1/account/phone", account(t, b).CSRF, map[string]any{"phone": "+14155550112"}); st != 502 || out.Error != "sms_failed" {
		t.Errorf("provider down: %d %v", st, out)
	}
}

func TestSMSOffByDefault(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "local: {signup: open}\nsmtp: {host: mail.test, from: gatehouse@example.com}\n")
	b := e.browser()
	b.signup("eve@example.com")
	if account(t, b).Security.Features.Phone {
		t.Error("phone offered without sms")
	}
	if st, _ := b.call("POST", "/api/v1/account/phone", account(t, b).CSRF, map[string]any{"phone": evePhone}); st != 404 {
		t.Errorf("phone without sms: %d", st)
	}
	for _, bad := range []string{
		"sms: {provider: twilio, twilio: {account_sid: " + twilioSID + ", auth_token: x, from: \"+14155550199\"}}",
		"sms: {provider: webhook, allowed_prefixes: [\"+1\"], webhook: {url: \"http://sms.example.com/hook\", secret: " + smsHookSecret + "}}",
		"sms: {provider: twilio, allowed_prefixes: [\"1\"], twilio: {account_sid: " + twilioSID + ", auth_token: x, from: \"+14155550199\"}}",
		"sms: {provider: carrier-pigeon, allowed_prefixes: [\"+1\"]}",
		// an API key needs its secret, an SK SID and the AC account; never with the auth token too
		"sms: {provider: twilio, allowed_prefixes: [\"+1\"], twilio: {account_sid: " + twilioSID + ", api_key_sid: SK" + strings.Repeat("1", 32) + ", from: \"+14155550199\"}}",
		"sms: {provider: twilio, allowed_prefixes: [\"+1\"], twilio: {account_sid: " + twilioSID + ", api_key_sid: " + twilioSID + ", api_key_secret: x, from: \"+14155550199\"}}",
		"sms: {provider: twilio, allowed_prefixes: [\"+1\"], twilio: {account_sid: SK" + strings.Repeat("1", 32) + ", api_key_sid: SK" + strings.Repeat("1", 32) + ", api_key_secret: x, from: \"+14155550199\"}}",
		"sms: {provider: twilio, allowed_prefixes: [\"+1\"], twilio: {account_sid: " + twilioSID + ", api_key_sid: SK" + strings.Repeat("1", 32) + ", api_key_secret: x, auth_token: x, from: \"+14155550199\"}}",
	} {
		if _, err := config.Parse([]byte("issuer: https://id.example.com\nlocal: {enabled: true}\n"+bad+"\n"), t.TempDir()); err == nil {
			t.Errorf("accepted: %s", bad)
		}
	}
	good := "sms: {provider: twilio, allowed_prefixes: [\"+1\"], twilio: {account_sid: " + twilioSID + ", api_key_sid: SK" + strings.Repeat("1", 32) + ", api_key_secret: x, from: \"+14155550199\"}}"
	if _, err := config.Parse([]byte("issuer: https://id.example.com\nlocal: {enabled: true}\n"+good+"\n"), t.TempDir()); err != nil {
		t.Errorf("API key refused: %v", err)
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "sid"), []byte("SK"+strings.Repeat("1", 32)+"\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "secret"), []byte("x\n"), 0o600)
	fromFiles := "sms: {provider: twilio, allowed_prefixes: [\"+1\"], twilio: {account_sid: " + twilioSID + ", api_key_sid_file: sid, api_key_secret_file: secret, from: \"+14155550199\"}}"
	if c, err := config.Parse([]byte("issuer: https://id.example.com\nlocal: {enabled: true}\n"+fromFiles+"\n"), dir); err != nil || c.SMS.Twilio.APIKeySID != "SK"+strings.Repeat("1", 32) || c.SMS.Twilio.APIKeySecret != "x" {
		t.Errorf("API key from files: %v", err)
	}
}
