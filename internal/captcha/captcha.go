// Package captcha checks captcha tokens with the provider: Cloudflare Turnstile or Google
// reCAPTCHA.
package captcha

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Imposter/gatehouse/internal/config"
)

// MaxAge is how old a solved captcha may be. The providers expire tokens sooner
// (Turnstile after 300s, reCAPTCHA after 2 minutes); this guards against a provider
// answer that says otherwise.
const MaxAge = 10 * time.Minute

// Verifier asks the captcha provider about the tokens its widget gave.
type Verifier struct {
	cfg  *config.Captcha
	url  string
	HTTP *http.Client
}

// New is the verifier for a configuration. verifyURL replaces the provider's endpoint ("" for
// none), for tests.
func New(cfg *config.Captcha, verifyURL string) *Verifier {
	if verifyURL == "" {
		verifyURL = cfg.VerifyURL()
	}
	// No redirects: the answer comes from the provider's endpoint itself.
	return &Verifier{cfg: cfg, url: verifyURL, HTTP: &http.Client{
		Timeout:       cfg.Timeout.D(),
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// Response is the providers' siteverify answer. Turnstile and reCAPTCHA share
// most of it; action and cdata are Turnstile's and reCAPTCHA v3's, score is v3's.
type Response struct {
	Success     bool     `json:"success"`
	ChallengeTS string   `json:"challenge_ts"`
	Hostname    string   `json:"hostname"`
	ErrorCodes  []string `json:"error-codes"`
	Action      string   `json:"action"`
	CData       string   `json:"cdata"`
	Score       *float64 `json:"score"`
}

// ErrUnavailable: the provider couldn't be reached, or gave no usable answer.
var ErrUnavailable = errors.New("captcha provider unavailable")

// Verify asks the provider about token and checks its answer for action (the flow) and,
// when binding is set, the interaction it was solved for (Turnstile's cdata). The reason
// is for the log only.
func (v *Verifier) Verify(ctx context.Context, token, action, binding string) (ok bool, reason string, err error) {
	form := url.Values{"secret": {v.cfg.SecretKey}, "response": {token}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, v.url, strings.NewReader(form.Encode()))
	if err != nil {
		return false, "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", "Gatehouse")
	res, err := v.HTTP.Do(req)
	if err != nil {
		return false, "", errors.Join(ErrUnavailable, err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return false, "", errors.Join(ErrUnavailable, errors.New(res.Status))
	}
	var out Response
	if err := json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(&out); err != nil {
		return false, "", errors.Join(ErrUnavailable, err)
	}
	switch {
	case !out.Success:
		return false, "not successful: " + strings.Join(out.ErrorCodes, " "), nil
	case !slices.Contains(v.cfg.Hostnames, strings.ToLower(out.Hostname)):
		return false, "solved on another site: " + out.Hostname, nil
	}
	if ts, err := time.Parse(time.RFC3339, out.ChallengeTS); err == nil && time.Since(ts) > MaxAge {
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

// CSP is the Content-Security-Policy of a UI page when captchas are on: the strict
// policy, plus exactly the provider's script, frame and connection origins.
func CSP(cp *config.Captcha) string {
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
