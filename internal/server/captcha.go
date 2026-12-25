package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Imposter/gatehouse/internal/clientnet"
	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/store"
)

// Captchas (captcha in the config): Cloudflare Turnstile or Google reCAPTCHA in front of
// sign-up, password sign-in, password reset requests and device codes. The browser renders
// the provider's widget with the public site key and sends the token it gets with the
// request; Gatehouse checks the token with the provider's siteverify API, with the secret
// key, which never leaves the server. Every check fails closed: no token, a token the
// provider doesn't vouch for, one for another site, action or interaction, one already
// used, or a provider that can't be reached, and the request is refused.

// The answers a request gets when its captcha isn't good enough.
const (
	captchaRequired    = "captcha_required"    // none sent, and one is needed
	captchaFailed      = "captcha_failed"      // the provider didn't vouch for it
	captchaUnavailable = "captcha_unavailable" // the provider couldn't be reached
)

// maxCaptchaToken is longer than any provider's tokens (Turnstile's are at most 2048).
const maxCaptchaToken = 4096

// captchaMaxAge is how old a solved captcha may be. The providers expire tokens sooner
// (Turnstile after 300s, reCAPTCHA after 2 minutes); this guards against a provider
// answer that says otherwise.
const captchaMaxAge = 10 * time.Minute

type captchaVerifier struct {
	cfg  *config.Captcha
	url  string
	http *http.Client
}

func newCaptchaVerifier(cfg *config.Captcha, verifyURL string) *captchaVerifier {
	if verifyURL == "" {
		verifyURL = cfg.VerifyURL()
	}
	// No redirects: the answer comes from the provider's endpoint itself.
	return &captchaVerifier{cfg: cfg, url: verifyURL, http: &http.Client{
		Timeout:       cfg.Timeout.D(),
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// siteverifyResponse is the providers' siteverify answer. Turnstile and reCAPTCHA share
// most of it; action and cdata are Turnstile's and reCAPTCHA v3's, score is v3's.
type siteverifyResponse struct {
	Success     bool     `json:"success"`
	ChallengeTS string   `json:"challenge_ts"`
	Hostname    string   `json:"hostname"`
	ErrorCodes  []string `json:"error-codes"`
	Action      string   `json:"action"`
	CData       string   `json:"cdata"`
	Score       *float64 `json:"score"`
}

var errCaptchaUnavailable = errors.New("captcha provider unavailable")

// verify asks the provider about token and checks its answer for action (the flow) and,
// when binding is set, the interaction it was solved for (Turnstile's cdata). The reason
// is for the log only.
func (v *captchaVerifier) verify(ctx context.Context, token, action, binding string) (ok bool, reason string, err error) {
	form := url.Values{"secret": {v.cfg.SecretKey}, "response": {token}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, v.url, strings.NewReader(form.Encode()))
	if err != nil {
		return false, "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", "Gatehouse")
	res, err := v.http.Do(req)
	if err != nil {
		return false, "", errors.Join(errCaptchaUnavailable, err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return false, "", errors.Join(errCaptchaUnavailable, errors.New(res.Status))
	}
	var out siteverifyResponse
	if err := json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(&out); err != nil {
		return false, "", errors.Join(errCaptchaUnavailable, err)
	}
	switch {
	case !out.Success:
		return false, "not successful: " + strings.Join(out.ErrorCodes, " "), nil
	case !slices.Contains(v.cfg.Hostnames, strings.ToLower(out.Hostname)):
		return false, "solved on another site: " + out.Hostname, nil
	}
	if ts, err := time.Parse(time.RFC3339, out.ChallengeTS); err == nil && time.Since(ts) > captchaMaxAge {
		return false, "solved too long ago", nil
	}
	switch v.cfg.Provider {
	case config.CaptchaTurnstile:
		if out.Action != action {
			return false, "for another action: " + out.Action, nil
		}
		if binding != "" && out.CData != binding {
			return false, "for another sign-in", nil
		}
	case config.CaptchaRecaptchaV3:
		if out.Action != action {
			return false, "for another action: " + out.Action, nil
		}
		if out.Score == nil || *out.Score < v.cfg.MinScore {
			return false, "score too low", nil
		}
	}
	return true, "", nil
}

// captchaBinding ties a Turnstile token to one interaction: the widget is rendered with it
// as cdata, and the provider's answer must carry it back.
func captchaBinding(ix *store.Interaction) string {
	if ix == nil {
		return ""
	}
	sum := sha256.Sum256([]byte("gatehouse-captcha\x00" + ix.IDHash))
	return hex.EncodeToString(sum[:16])
}

// captchaKeys are what a flow's failures are counted by in after_failures mode: the source
// network, and for password sign-in the email address too (whether or not it has an
// account, so needing a captcha says nothing about which addresses do).
func captchaKeys(r *http.Request, email string) []string {
	keys := []string{"net:" + clientnet.Source(ipFrom(r.Context()))}
	if email = strings.ToLower(strings.TrimSpace(email)); email != "" {
		keys = append(keys, "email:"+email)
	}
	return keys
}

// checkCaptcha answers false (and the request) when the flow needs a captcha and token
// isn't a good one. keys are the flow's failure keys, for after_failures mode.
func (s *Server) checkCaptcha(w http.ResponseWriter, r *http.Request, flow, token, binding string, keys []string) bool {
	cp := &s.cfg().Captcha
	if s.captcha == nil || !cp.Guards(flow) {
		return true
	}
	ctx := r.Context()
	if cp.AfterFailures() && !s.captchaDue(ctx, flow, keys) {
		return true
	}
	if token == "" || len(token) > maxCaptchaToken {
		s.metrics.Captcha(s.Realm(), flow, "missing")
		writeJSON(w, http.StatusForbidden, apiError{Error: captchaRequired})
		return false
	}
	ok, reason, err := s.captcha.verify(ctx, token, flow, binding)
	if err != nil {
		s.log.Warn("captcha not verified: the provider is unavailable", "flow", flow, "err", err)
		s.metrics.Captcha(s.Realm(), flow, "unavailable")
		writeJSON(w, http.StatusServiceUnavailable, apiError{Error: captchaUnavailable})
		return false
	}
	// Each token works once, here too: the providers refuse a second siteverify, and this
	// stops one being replayed against another instance before the provider has seen it.
	if ok && !s.allowNotice(ctx, "captcha:"+store.Hash(token), captchaMaxAge) {
		ok, reason = false, "replayed"
	}
	if !ok {
		s.metrics.Captcha(s.Realm(), flow, "failed")
		s.log.Info("captcha refused", "flow", flow, "reason", reason)
		s.audit(r, store.AuditEvent{Event: "captcha_failed", Detail: map[string]any{"flow": flow}})
		writeJSON(w, http.StatusForbidden, apiError{Error: captchaFailed})
		return false
	}
	s.metrics.Captcha(s.Realm(), flow, "passed")
	return true
}

// ---- failures, for after_failures mode -----------------------------------------------------

// captchaFailure counts a failure (or, for sign-up and reset requests, a request) of the
// flow against each key, when the flow is guarded after failures.
func (s *Server) captchaFailure(ctx context.Context, flow string, keys []string) {
	cp := &s.cfg().Captcha
	if s.captcha == nil || !cp.Guards(flow) || !cp.AfterFailures() {
		return
	}
	for _, k := range keys {
		s.countFailure(ctx, flow, k, cp.FailureWindow.D())
	}
}

// countFailure adds one to the named count of key, over window (in Redis when it is
// configured and answers, otherwise in this instance's memory). Realms count apart.
func (s *Server) countFailure(ctx context.Context, name, key string, window time.Duration) {
	key = s.cfg().RealmID() + "\x00" + key
	if s.shared != nil && s.shared.up() {
		err := s.shared.countFailure(context.WithoutCancel(ctx), name, key, window)
		if err == nil {
			return
		}
		s.sharedFailed(err)
	}
	s.failures.add(name+"\x00"+key, window)
}

// failureCount is the named count of key over window (see countFailure).
func (s *Server) failureCount(ctx context.Context, name, key string, window time.Duration) float64 {
	key = s.cfg().RealmID() + "\x00" + key
	if s.shared != nil && s.shared.up() {
		n, err := s.shared.failureCount(ctx, name, key, window)
		if err == nil {
			return n
		}
		s.sharedFailed(err)
	}
	return float64(s.failures.count(name+"\x00"+key, window))
}

// captchaDue reports whether any key has had the flow's failure count within the window.
func (s *Server) captchaDue(ctx context.Context, flow string, keys []string) bool {
	cp := &s.cfg().Captcha
	return slices.ContainsFunc(keys, func(k string) bool {
		return s.failureCount(ctx, flow, k, cp.FailureWindow.D()) >= float64(cp.Failures)
	})
}

// failureCounts counts events per key in a fixed window from the first (this instance's
// count; Redis's when configured).
type failureCounts struct {
	mu        sync.Mutex
	m         map[string]*failureWindow
	lastSweep time.Time
}

type failureWindow struct {
	start time.Time
	n     int
}

func (f *failureCounts) add(key string, window time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := time.Now()
	if f.m == nil {
		f.m = map[string]*failureWindow{}
	}
	if now.Sub(f.lastSweep) > time.Minute {
		for k, c := range f.m {
			if now.Sub(c.start) > 24*time.Hour {
				delete(f.m, k)
			}
		}
		f.lastSweep = now
	}
	c := f.m[key]
	if c == nil || now.Sub(c.start) > window {
		c = &failureWindow{start: now}
		f.m[key] = c
	}
	c.n++
}

func (f *failureCounts) count(key string, window time.Duration) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.m[key]
	if c == nil || time.Since(c.start) > window {
		return 0
	}
	return c.n
}

// ---- what the UI is told ---------------------------------------------------------------------

// apiCaptcha tells the UI how to render the captcha: the provider and public site key, the
// flows that need one, and the interaction binding. The secret key is never in it.
type apiCaptcha struct {
	Provider string `json:"provider"`
	SiteKey  string `json:"site_key"`
	// ScriptHost is where reCAPTCHA's script comes from (www.google.com or www.recaptcha.net).
	ScriptHost string `json:"script_host,omitempty"`
	Invisible  bool   `json:"invisible,omitempty"`
	// Required lists the flows that need a captcha now. In after_failures mode a flow can
	// also start needing one later: the UI shows the widget when it's told captcha_required.
	Required []string `json:"required"`
	// Guarded lists every flow that may ask for one.
	Guarded []string `json:"guarded"`
	CData   string   `json:"cdata,omitempty"`
}

// captchaFor is the UI's captcha settings for this request, or nil without captcha.
func (s *Server) captchaFor(r *http.Request, ix *store.Interaction) *apiCaptcha {
	cp := &s.cfg().Captcha
	if s.captcha == nil {
		return nil
	}
	out := &apiCaptcha{Provider: cp.Provider, SiteKey: cp.SiteKey, Invisible: cp.Invisible, Guarded: cp.On, Required: []string{}, CData: captchaBinding(ix)}
	if cp.Recaptcha() {
		out.ScriptHost = cp.RecaptchaHost()
	}
	for _, f := range cp.On {
		if !cp.AfterFailures() || s.captchaDue(r.Context(), f, captchaKeys(r, "")) {
			out.Required = append(out.Required, f)
		}
	}
	return out
}

// captchaCSP is the Content-Security-Policy of a UI page when captchas are on: the strict
// policy, plus exactly the provider's script, frame and connection origins.
func captchaCSP(cp *config.Captcha) string {
	var hosts string
	if cp.Provider == config.CaptchaTurnstile {
		hosts = "https://challenges.cloudflare.com"
	} else {
		h := "https://" + cp.RecaptchaHost()
		hosts = h + "/recaptcha/ https://www.gstatic.com/recaptcha/"
		if !cp.RecaptchaNet {
			hosts += " https://recaptcha.google.com/recaptcha/"
		}
	}
	return "default-src 'none'; script-src 'self' " + hosts + "; style-src 'self'; img-src 'self' data:; font-src 'self'; " +
		"connect-src 'self' " + hosts + "; frame-src " + hosts + "; manifest-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
}
