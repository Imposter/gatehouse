package i18n

import (
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"

	"golang.org/x/text/language"
)

var placeholder = regexp.MustCompile(`\{[a-z_]+\}`)

// messageSet groups a catalog's entries by message: a plural message's forms under its id.
type messageSet map[string]map[string]string // id -> form ("" for none) -> text

func groups(c *Catalog) messageSet {
	out := messageSet{}
	for k, v := range c.msgs {
		id, form, _ := strings.Cut(k, "#")
		if out[id] == nil {
			out[id] = map[string]string{}
		}
		out[id][form] = v
	}
	return out
}

func placeholders(forms map[string]string) []string {
	seen := map[string]bool{}
	for _, v := range forms {
		for _, p := range placeholder.FindAllString(v, -1) {
			seen[p] = true
		}
	}
	return slices.Sorted(maps.Keys(seen))
}

func TestShipped(t *testing.T) {
	if err := Err(); err != nil {
		t.Fatal(err)
	}
	got := Shipped()
	for _, want := range []string{"en", "de", "es", "fr", "pt-BR", "ja", "zh-Hans", "ar"} {
		if !slices.Contains(got, want) {
			t.Errorf("no %s catalog (have %v)", want, got)
		}
	}
	if Get("ar").Dir != "rtl" || Get("en").Dir != "ltr" || Get("ja").Dir != "ltr" {
		t.Error("writing directions")
	}
}

// Every catalog has exactly the source's messages, each with the same placeholders, and a
// plural message has exactly the forms its language uses.
func TestCatalogsComplete(t *testing.T) {
	src := groups(Get(Source))
	for _, tag := range Shipped() {
		c := Get(tag)
		got := groups(c)
		for id := range src {
			if got[id] == nil {
				t.Errorf("%s: missing %s", tag, id)
			}
		}
		for id, forms := range got {
			srcForms, ok := src[id]
			if !ok {
				t.Errorf("%s: %s is not in %s.json", tag, id, Source)
				continue
			}
			if a, b := placeholders(forms), placeholders(srcForms); !slices.Equal(a, b) {
				t.Errorf("%s: %s has placeholders %v, %s.json has %v", tag, id, a, Source, b)
			}
			_, plain := srcForms[""]
			if plain {
				if len(forms) != 1 || forms[""] == "" {
					t.Errorf("%s: %s must be a plain message", tag, id)
				}
				continue
			}
			want := c.PluralForms()
			if have := slices.Sorted(maps.Keys(forms)); !slices.Equal(have, sortedCopy(want)) {
				t.Errorf("%s: %s has plural forms %v, %s needs %v", tag, id, have, tag, want)
			}
			for f, v := range forms {
				if strings.TrimSpace(v) == "" {
					t.Errorf("%s: %s#%s is empty", tag, id, f)
				}
			}
		}
	}
}

func sortedCopy(s []string) []string { return slices.Sorted(slices.Values(s)) }

func TestFormatting(t *testing.T) {
	en, de, ar, ja := Get("en"), Get("de"), Get("ar"), Get("ja")
	if got := en.N("mail.duration.days", 3, nil); got != "3 days" {
		t.Errorf("en 3 days: %q", got)
	}
	if got := en.N("mail.duration.hours", 1, nil); got != "an hour" {
		t.Errorf("en 1 hour: %q", got)
	}
	if got := de.T("verify.body", nil, "email", "a@example.com"); got != "Bestätigen Sie, dass a@example.com Ihre Adresse ist." {
		t.Errorf("de placeholder: %q", got)
	}
	if ar.PluralForm(2) != "two" || ar.PluralForm(3) != "few" || ar.PluralForm(11) != "many" || ja.PluralForm(1) != "other" {
		t.Error("plural rules")
	}
	// Overrides win, the last first; a message no catalog has is its id.
	o := Overrides{{"login.title": "All"}, {"login.title": "Mine"}}
	if got := de.T("login.title", o); got != "Mine" {
		t.Errorf("override: %q", got)
	}
	if got := de.T("no.such", nil); got != "no.such" {
		t.Errorf("missing: %q", got)
	}
}

func TestMatcher(t *testing.T) {
	m := NewMatcher([]string{"en", "de", "pt-BR", "zh-Hans", "ar"})
	for _, c := range []struct {
		prefs, want string
	}{
		{"de-AT", "de"},
		{"pt", "pt-BR"},
		{"zh-CN", "zh-Hans"},
		{"fr de", "de"},
		{"ar-EG", "ar"},
		{"xx-invalid!! de", "de"},
	} {
		got, ok := m.Match(ParseList(c.prefs)...)
		if !ok || got != c.want {
			t.Errorf("%q: got %q %v, want %q", c.prefs, got, ok, c.want)
		}
	}
	if got, ok := m.Match(language.Make("ko")); ok {
		t.Errorf("ko matched %q", got)
	}
	if _, ok := m.Match(); ok {
		t.Error("no preference matched")
	}
	if got, ok := m.Match(ParseAcceptLanguage("fr-CH, fr;q=0.9, de;q=0.8, *;q=0.5")...); !ok || got != "de" {
		t.Errorf("Accept-Language: %q %v", got, ok)
	}
}
