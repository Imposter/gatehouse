package i18n

import (
	"slices"
	"strings"
	"testing"
)

// Every shipped language has every config field's words, translated from the English as
// it is now.
func TestConfigWordsTranslated(t *testing.T) {
	cats, err := ConfigCatalogs()
	if err != nil {
		t.Fatal(err)
	}
	en := cats[Source].English
	if len(en) == 0 {
		t.Fatal("config/en.json is empty: run go generate ./internal/config")
	}
	for _, tag := range Shipped() {
		if tag == Source {
			continue
		}
		c := cats[tag]
		if c == nil {
			t.Errorf("%s: no ui/locales/config/%s.json", tag, tag)
			continue
		}
		var missing, stale, extra, empty []string
		for k, src := range en {
			tr, ok := c.Translated[k]
			switch {
			case !ok:
				missing = append(missing, k)
			case tr.Source != src:
				stale = append(stale, k)
			case strings.TrimSpace(tr.Text) == "":
				empty = append(empty, k)
			}
		}
		for k := range c.Translated {
			if _, ok := en[k]; !ok {
				extra = append(extra, k)
			}
		}
		for _, l := range []struct {
			what string
			keys []string
		}{{"missing", missing}, {"stale (the English changed)", stale}, {"empty", empty}, {"not in en.json", extra}} {
			if len(l.keys) > 0 {
				slices.Sort(l.keys)
				t.Errorf("%s: %d keys %s, such as %s", tag, len(l.keys), l.what, strings.Join(l.keys[:min(5, len(l.keys))], ", "))
			}
		}
	}
}

// A stale translation gives way to the English.
func TestConfigWordsFallBack(t *testing.T) {
	cats, err := ConfigCatalogs()
	if err != nil {
		t.Fatal(err)
	}
	en := cats[Source].English
	words := ConfigWords("de")
	if len(words) != len(en) {
		t.Fatalf("%d words, want %d", len(words), len(en))
	}
	c := cats["de"]
	if c == nil {
		t.Skip("no German config catalog yet")
	}
	for k, src := range en {
		tr := c.Translated[k]
		want := src
		if tr.Source == src && tr.Text != "" {
			want = tr.Text
		}
		if words[k] != want {
			t.Errorf("%s: %q, want %q", k, words[k], want)
		}
	}
	if got := ConfigWords("xx"); len(got) != len(en) {
		t.Errorf("an unknown language: %d words", len(got))
	}
}
