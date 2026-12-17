package config

import (
	"slices"
	"testing"
)

func TestI18nDefaults(t *testing.T) {
	c, err := Parse([]byte(base), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if c.I18n.DefaultLocale != "en" || !slices.Contains(c.I18n.Locales, "ar") || !slices.Contains(c.I18n.Locales, "zh-Hans") || !c.I18n.ShowPicker() {
		t.Errorf("defaults: %+v", c.I18n)
	}
	if o := c.I18n.Offered(); o[0] != "en" || len(o) != len(c.I18n.Locales) {
		t.Errorf("offered: %v", o)
	}
	c, err = Parse([]byte(base+"i18n: {default_locale: pt-br, locales: [EN, pt-BR, de, de], picker: false}\n"), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if c.I18n.DefaultLocale != "pt-BR" || !slices.Equal(c.I18n.Locales, []string{"en", "pt-BR", "de"}) || c.I18n.ShowPicker() {
		t.Errorf("canonical: %+v", c.I18n)
	}
	if o := c.I18n.Offered(); !slices.Equal(o, []string{"pt-BR", "en", "de"}) {
		t.Errorf("offered: %v", o)
	}
	c, _ = Parse([]byte(base+"i18n: {locales: [en]}\n"), t.TempDir())
	if c.I18n.ShowPicker() {
		t.Error("a picker for one language")
	}
}

func TestI18nRejects(t *testing.T) {
	for name, raw := range map[string]string{
		"unshipped locale":    "i18n: {locales: [en, tlh]}\n",
		"malformed locale":    "i18n: {locales: [\"not a tag\"]}\n",
		"default not offered": "i18n: {default_locale: de, locales: [en, fr]}\n",
		"unshipped default":   "i18n: {default_locale: ko}\n",
		"unknown i18n field":  "i18n: {fallback: en}\n",
	} {
		if _, err := Parse([]byte(base+raw), t.TempDir()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A realm can offer its own languages.
func TestI18nPerRealm(t *testing.T) {
	c, err := Parse([]byte(`
upstreams: [{id: google, issuer: "https://accounts.google.com", client_id: x, client_secret: y}]
i18n: {default_locale: de}
realms:
  - id: default
    issuer: https://id.example.com
  - id: acme
    issuer: https://id.example.com/realms/acme
    i18n: {default_locale: fr, locales: [fr, en]}
`), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if d := c.Realm("default").I18n; d.DefaultLocale != "de" || len(d.Locales) < 8 {
		t.Errorf("default realm: %+v", d)
	}
	if a := c.Realm("acme").I18n; a.DefaultLocale != "fr" || !slices.Equal(a.Locales, []string{"fr", "en"}) {
		t.Errorf("acme: %+v", a)
	}
}
