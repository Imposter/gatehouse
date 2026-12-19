package server

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Imposter/gatehouse/internal/config"
)

// fieldType follows a path through the config types by their yaml names: the type of the
// field at the end, or nil when a step isn't a field.
func fieldType(path string) reflect.Type {
	t := reflect.TypeOf(config.Config{})
	for _, step := range strings.Split(path, ".") {
		for t.Kind() == reflect.Pointer {
			t = t.Elem()
		}
		if t.Kind() != reflect.Struct {
			return nil
		}
		var next reflect.Type
		for i := range t.NumField() {
			if name, _, _ := strings.Cut(t.Field(i).Tag.Get("yaml"), ","); name == step {
				next = t.Field(i).Type
			}
		}
		if next == nil {
			return nil
		}
		t = next
	}
	return t
}

// Every feature's field is in the config types: a bool (or *bool) where it is toggled, a
// string for an enum, and its key is a setting.
func TestFeaturePaths(t *testing.T) {
	seen := map[string]bool{}
	for _, f := range features {
		if seen[f.id] {
			t.Errorf("feature %s twice", f.id)
		}
		seen[f.id] = true
		ft := fieldType(f.path)
		if ft == nil {
			t.Errorf("%s: %s is not a config field", f.id, f.path)
			continue
		}
		k, _, _ := strings.Cut(f.path, ".")
		if !slices.Contains(config.SettingKeys(), k) {
			t.Errorf("%s: %s is not a setting", f.id, k)
		}
		if !slices.Contains([]string{"sign_in", "security", "protocols", "integrations", "operations"}, f.group) {
			t.Errorf("%s: group %q", f.id, f.group)
		}
		for _, r := range f.requires {
			if _, ok := requirements[r]; !ok {
				t.Errorf("%s: unknown requirement %s", f.id, r)
			}
		}
		if !f.toggle {
			continue
		}
		for ft.Kind() == reflect.Pointer {
			ft = ft.Elem()
		}
		switch {
		case f.options != nil:
			if ft.Kind() != reflect.String || !slices.Contains(f.options, f.onValue) || !slices.Contains(f.options, f.offValue) {
				t.Errorf("%s: an enum toggle of %s (%s) %q/%q", f.id, f.path, ft, f.onValue, f.offValue)
			}
		case ft.Kind() != reflect.Bool:
			t.Errorf("%s: toggled, but %s is a %s", f.id, f.path, ft)
		}
	}
	for r, q := range requirements {
		if !slices.Contains(config.SettingKeys(), q.key) {
			t.Errorf("requirement %s: %s is not a setting", r, q.key)
		}
	}
}

func featureMap(t *testing.T, src string) map[string]featureView {
	t.Helper()
	c, err := config.Parse([]byte(src), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]featureView{}
	for _, f := range featureList(c, c) {
		out[f.ID] = f
	}
	return out
}

// The features of a sample config: what is on, and what toggles them.
func TestFeatureList(t *testing.T) {
	const base = "issuer: http://localhost:9000\n"
	fs := featureMap(t, base+"local: {enabled: true}\n")
	if len(fs) != len(features) {
		t.Fatalf("%d features of %d", len(fs), len(features))
	}
	wantOn := map[string]bool{"local_accounts": true, "passkeys": true, "account_link": true, "account_delete": true,
		"common_passwords": true, "context_words": true, "runtime_config": true}
	for id, f := range fs {
		if f.On != wantOn[id] {
			t.Errorf("defaults: %s on=%v", id, f.On)
		}
	}
	if f := fs["passkeys"]; f.Key != "passkeys" || f.Toggle == nil || f.Toggle.Path != "passkeys.enabled" || f.Toggle.On != "true" || f.Toggle.Off != "false" {
		t.Errorf("passkeys: %+v %+v", f, f.Toggle)
	}
	if f := fs["signup"]; f.Value != "invite" || f.Toggle == nil || f.Toggle.On != "open" || len(f.Toggle.Options) != 3 {
		t.Errorf("signup: %+v", f)
	}
	if f := fs["email_code"]; len(f.Requires) != 2 || f.Requires[0].ID != "email" || f.Requires[0].Met || !f.Requires[1].Met {
		t.Errorf("email_code requires: %+v", f.Requires)
	}
	if f := fs["webhooks"]; f.Toggle != nil {
		t.Errorf("webhooks is changed on its setting: %+v", f)
	}

	fs = featureMap(t, base+`
passkeys: {enabled: false}
smtp: {host: smtp.example.com, from: id@example.com}
local: {enabled: true, signup: open, email_code: {enabled: true}, magic_link: {enabled: true}}
dcr: {enabled: true}
par: {required: true}
dpop: {require_nonce: true}
organizations: {enabled: true}
cimd: {allowed_hosts: [apps.example.com]}
terms: {version: "2026-01", url: https://example.com/terms, required: true}
passwords: {common_list: false, breach_check: {enabled: true}}
admin:
  runtime_config: false
  console: {access: {emails: [a@example.com]}, require_mfa: false}
clients:
  - client_id: tv
    grant_types: [urn:ietf:params:oauth:grant-type:device_code]
    access: {any_user: true}
`)
	for id, on := range map[string]bool{
		"passkeys": false, "signup": true, "email_code": true, "magic_link": true, "verified_email": true,
		"dcr": true, "par_required": true, "dpop_nonce": true, "organizations": true, "cimd": true, "terms": true,
		"common_passwords": false, "breach_check": true, "runtime_config": false, "console_mfa": false,
		"device_flow": true, "ciba": false, "email": true, "impersonation": false,
	} {
		if fs[id].On != on {
			t.Errorf("%s on=%v, want %v", id, fs[id].On, on)
		}
	}
	if f := fs["email_code"]; !f.Requires[0].Met {
		t.Errorf("email is configured: %+v", f.Requires)
	}
	if f := fs["signup"]; f.Value != "open" {
		t.Errorf("signup: %+v", f)
	}
	if f := fs["email"]; f.Key != "smtp" || f.Path != "smtp" {
		t.Errorf("email: %+v", f)
	}
}

// The features view, for every console level.
func TestFeaturesView(t *testing.T) {
	e := newEnv(t, "")
	var out featuresResponse
	e.mustAdmin(200, "GET", "/features", nil).into(&out)
	if out.Realm == "" || len(out.Features) != len(features) {
		t.Fatalf("features: %+v", out)
	}
}
