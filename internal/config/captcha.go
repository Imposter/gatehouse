package config

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Captcha providers.
const (
	CaptchaTurnstile   = "turnstile"    // Cloudflare Turnstile
	CaptchaRecaptchaV2 = "recaptcha_v2" // Google reCAPTCHA v2: the checkbox, or invisible
	CaptchaRecaptchaV3 = "recaptcha_v3" // Google reCAPTCHA v3: a score, no challenge
)

// The flows a captcha can guard. Each is the provider's action name too.
const (
	CaptchaSignup         = "signup"
	CaptchaPasswordLogin  = "password_login"
	CaptchaPasswordForgot = "password_forgot"
	CaptchaDeviceCode     = "device_code"
	CaptchaEmailCode      = "email_code" // asking for a sign-in code or link by email
)

// CaptchaFlows lists every flow a captcha can guard.
var CaptchaFlows = []string{CaptchaSignup, CaptchaPasswordLogin, CaptchaPasswordForgot, CaptchaDeviceCode, CaptchaEmailCode}

// Captcha asks people to pass a captcha before sign-up, password sign-in, a password reset
// request or entering a device code. Off unless provider is set. Verification is done by
// Gatehouse with the provider (the secret key never reaches the browser), and fails closed:
// when the provider can't be reached, the request is refused.
type Captcha struct {
	// Captcha provider: `turnstile` (Cloudflare), `recaptcha_v2` or `recaptcha_v3` (Google).
	// Empty turns captchas off.
	Provider string `yaml:"provider" docs:"configuration.md#captcha"`
	// Site key: The provider's public key, which the browser renders the widget with.
	SiteKey string `yaml:"site_key"`
	// Secret key: The provider's secret key, which Gatehouse verifies answers with. It is
	// never sent to the browser. Set it or secret_file.
	SecretKey string `yaml:"secret_key" file:"secret_file"`
	// Secret key file: A file holding the provider's secret key, instead of secret_key.
	SecretFile string `yaml:"secret_file" example:"/run/secrets/captcha"`
	// Guarded flows: The flows that ask for a captcha: signup, password_login,
	// password_forgot, device_code and email_code. Empty means all of them.
	On []string `yaml:"on"`
	// Captcha mode: `always` asks on every request of a guarded flow; `after_failures` only
	// once a network or an email address has had too many failures.
	//
	// Failures are wrong passwords and device codes; for sign-up and reset requests every
	// request counts.
	Mode string `yaml:"mode" default:"always"`
	// Failures before a captcha: With after_failures, how many failures within the failure
	// window bring up the captcha.
	Failures int `yaml:"failures" default:"3" min:"1" unit:"failures"`
	// Failure window: With after_failures, how long failures are counted for.
	FailureWindow Duration `yaml:"failure_window" default:"1h" min:"1m" max:"24h"`
	// Minimum score: The lowest reCAPTCHA v3 score accepted, from 0.0 (a bot) to 1.0 (a
	// person). Only for recaptcha_v3.
	MinScore float64 `yaml:"min_score" default:"0.5" min:"0" max:"1"`
	// Invisible widget: Shows reCAPTCHA v2 as the invisible widget instead of the checkbox.
	// Only for recaptcha_v2.
	Invisible bool `yaml:"invisible"`
	// Use recaptcha.net: Loads and verifies reCAPTCHA through www.recaptcha.net instead of
	// www.google.com, for networks where google.com is blocked.
	RecaptchaNet bool `yaml:"recaptcha_net" advanced:"true"`
	// Allowed hostnames: The hosts the provider must report the captcha was solved on.
	// Empty means the issuer's host.
	Hostnames []string `yaml:"hostnames" advanced:"true"`
	// Verification timeout: How long the call that verifies an answer may take.
	Timeout Duration `yaml:"timeout" default:"5s" max:"30s" advanced:"true"`
}

// Enabled says whether captchas are configured.
func (c *Captcha) Enabled() bool { return c.Provider != "" }

// Guards says whether the flow needs a captcha (always, or after failures).
func (c *Captcha) Guards(flow string) bool { return c.Enabled() && slices.Contains(c.On, flow) }

// AfterFailures says whether a captcha is only asked for after failures.
func (c *Captcha) AfterFailures() bool { return c.Mode == "after_failures" }

// Recaptcha says whether the provider is one of Google's.
func (c *Captcha) Recaptcha() bool {
	return c.Provider == CaptchaRecaptchaV2 || c.Provider == CaptchaRecaptchaV3
}

// RecaptchaHost is where reCAPTCHA is loaded from and verified with.
func (c *Captcha) RecaptchaHost() string {
	if c.RecaptchaNet {
		return "www.recaptcha.net"
	}
	return "www.google.com"
}

// VerifyURL is the provider's siteverify endpoint.
func (c *Captcha) VerifyURL() string {
	if c.Provider == CaptchaTurnstile {
		return "https://challenges.cloudflare.com/turnstile/v0/siteverify"
	}
	return "https://" + c.RecaptchaHost() + "/recaptcha/api/siteverify"
}

var captchaKeyRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,200}$`)

func (c *Config) finishCaptcha(baseDir string) error {
	cp := &c.Captcha
	if !cp.Enabled() {
		if cp.SiteKey != "" || cp.SecretKey != "" || cp.SecretFile != "" {
			return errors.New("captcha: set provider (turnstile, recaptcha_v2 or recaptcha_v3)")
		}
		return nil
	}
	switch cp.Provider {
	case CaptchaTurnstile, CaptchaRecaptchaV2, CaptchaRecaptchaV3:
	default:
		return fmt.Errorf("captcha.provider must be turnstile, recaptcha_v2 or recaptcha_v3, not %q", cp.Provider)
	}
	if cp.SecretKey != "" && cp.SecretFile != "" {
		return errors.New("captcha: set secret_key or secret_file, not both")
	}
	if cp.SecretFile != "" {
		s, err := readSecretFile(baseDir, cp.SecretFile)
		if err != nil {
			return fmt.Errorf("captcha.secret_file: %w", err)
		}
		cp.SecretKey = s
	}
	if cp.SecretKey == "" || cp.SiteKey == "" {
		return errors.New("captcha needs site_key and secret_key (or secret_file)")
	}
	// The site key goes into the page's script; keep it to the characters keys use.
	if !captchaKeyRe.MatchString(cp.SiteKey) {
		return errors.New("captcha.site_key has unexpected characters")
	}
	if cp.SiteKey == cp.SecretKey {
		return errors.New("captcha: site_key and secret_key are the same; the secret must not be sent to browsers")
	}
	if len(cp.On) == 0 {
		cp.On = slices.Clone(CaptchaFlows)
	}
	for _, f := range cp.On {
		if !slices.Contains(CaptchaFlows, f) {
			return fmt.Errorf("captcha.on: %q is not one of %s", f, strings.Join(CaptchaFlows, ", "))
		}
	}
	def(&cp.Mode, "always")
	if cp.Mode != "always" && cp.Mode != "after_failures" {
		return fmt.Errorf("captcha.mode must be always or after_failures, not %q", cp.Mode)
	}
	def(&cp.Failures, 3)
	def(&cp.FailureWindow, Duration(time.Hour))
	if cp.Failures < 1 {
		return errors.New("captcha.failures must be at least 1")
	}
	if cp.FailureWindow.D() < time.Minute || cp.FailureWindow.D() > 24*time.Hour {
		return errors.New("captcha.failure_window must be between 1m and 24h")
	}
	if cp.MinScore == 0 {
		cp.MinScore = 0.5
	}
	if cp.MinScore < 0 || cp.MinScore > 1 {
		return errors.New("captcha.min_score must be between 0 and 1")
	}
	if cp.Provider != CaptchaRecaptchaV3 && cp.MinScore != 0.5 {
		return errors.New("captcha.min_score is for recaptcha_v3")
	}
	if cp.Invisible && cp.Provider != CaptchaRecaptchaV2 {
		return errors.New("captcha.invisible is for recaptcha_v2")
	}
	if cp.RecaptchaNet && !cp.Recaptcha() {
		return errors.New("captcha.recaptcha_net is for reCAPTCHA")
	}
	if len(cp.Hostnames) == 0 {
		u, _ := url.Parse(c.Issuer)
		cp.Hostnames = []string{u.Hostname()}
	}
	cp.Hostnames = lowerAll(cp.Hostnames)
	def(&cp.Timeout, Duration(5*time.Second))
	if cp.Timeout.D() > 30*time.Second {
		return errors.New("captcha.timeout must be at most 30s")
	}
	return nil
}
