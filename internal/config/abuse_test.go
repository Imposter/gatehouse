package config

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestPasswordsAndLockout(t *testing.T) {
	c, err := Parse([]byte(base), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p := c.Passwords
	if p.MinLength != 10 || p.MaxLength != 512 || p.RequireClasses != 0 || !p.UseCommonList() || !p.UseContextWords() ||
		p.BreachCheck.Enabled || !p.BreachCheck.BreachFailOpen() || p.BreachCheck.MinCount != 1 || p.BreachCheck.Timeout.D() != 3*time.Second {
		t.Errorf("password defaults: %+v", p)
	}
	if c.Lockout.Enabled() || !c.Lockout.Notify() {
		t.Errorf("lockout defaults: %+v", c.Lockout)
	}
	if !c.Local.Notify() {
		t.Error("local.notify_user should default to true")
	}
	if w := p.WrongPassword; w.NotifyUser || w.NotifyEvery.D() != time.Hour {
		t.Errorf("wrong password defaults: %+v", w)
	}
	// The legacy local.password_min_length still sets the minimum.
	c, err = Parse([]byte(base+"local: {password_min_length: 14}\n"), t.TempDir())
	if err != nil || c.Passwords.MinLength != 14 {
		t.Errorf("legacy min length: %v %d", err, c.Passwords.MinLength)
	}
	c, err = Parse([]byte(base+"passwords: {min_length: 12}\n"), t.TempDir())
	if err != nil || c.Local.PasswordMinLength != 12 {
		t.Errorf("min length: %v %d", err, c.Local.PasswordMinLength)
	}
	c, err = Parse([]byte(base+"lockout: {max_failures: 10, window: 30m, duration: 1h, notify_user: false}\n"), t.TempDir())
	if err != nil || !c.Lockout.Enabled() || c.Lockout.Notify() || c.Lockout.Duration.D() != time.Hour {
		t.Errorf("lockout: %v %+v", err, c.Lockout)
	}
	for name, raw := range map[string]string{
		"lengths disagree":   "local: {password_min_length: 14}\npasswords: {min_length: 12}\n",
		"min too short":      "passwords: {min_length: 6}\n",
		"max too short":      "passwords: {max_length: 32}\n",
		"classes":            "passwords: {require_classes: 5}\n",
		"breach min count":   "passwords: {breach_check: {enabled: true, min_count: -1}}\n",
		"lockout too low":    "lockout: {max_failures: 2}\n",
		"lockout permanent":  "lockout: {max_failures: 5, duration: 48h}\n",
		"lockout tiny":       "lockout: {max_failures: 5, window: 1s}\n",
		"unknown password":   "passwords: {composition: true}\n",
		"lockout negative":   "lockout: {max_failures: -1}\n",
		"notices too often":  "passwords: {wrong_password: {notify_user: true, notify_every: 1m}}\n",
		"notices too rarely": "passwords: {wrong_password: {notify_user: true, notify_every: 48h}}\n",
		"breach slow":        "passwords: {breach_check: {enabled: true, timeout: 1m}}\n",
	} {
		if _, err := Parse([]byte(base+raw), t.TempDir()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCaptchaConfig(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "captcha.secret"), []byte("file-secret\n"), 0o600)
	c, err := Parse([]byte(base+"captcha: {provider: turnstile, site_key: 0x4AAA-site, secret_file: captcha.secret}\n"), dir)
	if err != nil {
		t.Fatal(err)
	}
	cp := c.Captcha
	if !cp.Enabled() || cp.SecretKey != "file-secret" || !slices.Equal(cp.On, CaptchaFlows) || cp.Mode != "always" || cp.AfterFailures() ||
		!slices.Equal(cp.Hostnames, []string{"auth.example.com"}) || cp.VerifyURL() != "https://challenges.cloudflare.com/turnstile/v0/siteverify" {
		t.Errorf("turnstile: %+v", cp)
	}
	c, err = Parse([]byte(base+"captcha: {provider: recaptcha_v3, site_key: s, secret_key: k, min_score: 0.7, on: [signup], mode: after_failures, recaptcha_net: true}\n"), dir)
	if err != nil || c.Captcha.MinScore != 0.7 || !c.Captcha.Guards(CaptchaSignup) || c.Captcha.Guards(CaptchaPasswordLogin) ||
		c.Captcha.VerifyURL() != "https://www.recaptcha.net/recaptcha/api/siteverify" || c.Captcha.Failures != 3 {
		t.Errorf("recaptcha v3: %v %+v", err, c.Captcha)
	}
	if c, _ := Parse([]byte(base), dir); c.Captcha.Enabled() || c.Captcha.Guards(CaptchaSignup) {
		t.Error("captcha on by default")
	}
	for name, raw := range map[string]string{
		"unknown provider": "captcha: {provider: hcaptcha2, site_key: s, secret_key: k}\n",
		"no secret":        "captcha: {provider: turnstile, site_key: s}\n",
		"no provider":      "captcha: {site_key: s, secret_key: k}\n",
		"same keys":        "captcha: {provider: turnstile, site_key: s, secret_key: s}\n",
		"bad flow":         "captcha: {provider: turnstile, site_key: s, secret_key: k, on: [token]}\n",
		"bad mode":         "captcha: {provider: turnstile, site_key: s, secret_key: k, mode: sometimes}\n",
		"score for v2":     "captcha: {provider: recaptcha_v2, site_key: s, secret_key: k, min_score: 0.9}\n",
		"score too big":    "captcha: {provider: recaptcha_v3, site_key: s, secret_key: k, min_score: 2}\n",
		"invisible v3":     "captcha: {provider: recaptcha_v3, site_key: s, secret_key: k, invisible: true}\n",
		"site key quote":   "captcha: {provider: turnstile, site_key: \"a'b\", secret_key: k}\n",
		"both secrets":     "captcha: {provider: turnstile, site_key: s, secret_key: k, secret_file: captcha.secret}\n",
	} {
		if _, err := Parse([]byte(base+raw), dir); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
