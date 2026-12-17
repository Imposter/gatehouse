// Package i18n holds Gatehouse's message catalogs (the UI's text and the account emails'),
// picks the locale for a request, and formats messages with placeholders and plural forms.
//
// A catalog is a flat JSON object from message id to text, one file per locale in
// ui/locales (embedded in the binary). English (en.json) is the source: every other catalog
// has exactly its ids. Text may hold {name} placeholders. A message whose wording depends on
// a number is written once per plural form, as "id#one", "id#other" (and "id#zero", "id#two",
// "id#few", "id#many" for languages that have them, following CLDR); the number is {n}.
package i18n

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/text/feature/plural"
	"golang.org/x/text/language"

	"github.com/Imposter/gatehouse/ui"
)

// Source is the locale every other catalog translates, and the last fallback for a message.
const Source = "en"

// Catalog is one locale's messages.
type Catalog struct {
	// Tag is the locale's canonical BCP 47 tag, as the catalog's file is named.
	Tag string
	// Dir is the writing direction: "ltr" or "rtl".
	Dir string

	tag  language.Tag
	msgs map[string]string // open-ended: message id -> text
}

var (
	loadOnce sync.Once
	catalogs map[string]*Catalog
	shipped  []string
	loadErr  error
)

func load() {
	catalogs = map[string]*Catalog{}
	loadErr = fs.WalkDir(ui.Locales(), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(name, ".json") {
			return err
		}
		c, err := parseCatalog(ui.Locales(), name)
		if err != nil {
			return err
		}
		catalogs[c.Tag] = c
		return nil
	})
	if loadErr == nil && catalogs[Source] == nil {
		loadErr = fmt.Errorf("i18n: no %s catalog", Source)
	}
	shipped = slices.Sorted(maps.Keys(catalogs))
}

func parseCatalog(fsys fs.FS, name string) (*Catalog, error) {
	tagName := strings.TrimSuffix(name, ".json")
	tag, err := language.Parse(tagName)
	if err != nil || tag.String() != tagName {
		return nil, fmt.Errorf("i18n: %s: name the file after the locale's canonical tag", name)
	}
	b, err := fs.ReadFile(fsys, name)
	if err != nil {
		return nil, err
	}
	var msgs map[string]string
	if err := json.Unmarshal(b, &msgs); err != nil {
		return nil, fmt.Errorf("i18n: %s: %w", name, err)
	}
	return &Catalog{Tag: tagName, Dir: direction(tag), tag: tag, msgs: msgs}, nil
}

// direction is the writing direction of a locale's script.
func direction(t language.Tag) string {
	s, _ := t.Script()
	switch s.String() {
	case "Arab", "Hebr", "Thaa", "Syrc", "Nkoo", "Adlm", "Rohg":
		return "rtl"
	}
	return "ltr"
}

func catalogsLoaded() (map[string]*Catalog, error) {
	loadOnce.Do(load)
	return catalogs, loadErr
}

// Shipped lists the tags of every catalog in the binary, sorted.
func Shipped() []string {
	if _, err := catalogsLoaded(); err != nil {
		return nil
	}
	return slices.Clone(shipped)
}

// Get returns the catalog for a shipped tag (canonical form), or nil.
func Get(tag string) *Catalog {
	c, err := catalogsLoaded()
	if err != nil {
		return nil
	}
	return c[tag]
}

// Err reports a catalog that failed to load (a build problem; the tests catch it).
func Err() error {
	_, err := catalogsLoaded()
	return err
}

// Canonical returns a tag's canonical form ("pt-br" -> "pt-BR"), or an error for one that
// isn't well-formed.
func Canonical(tag string) (string, error) {
	t, err := language.Parse(tag)
	if err != nil {
		return "", fmt.Errorf("%q is not a language tag", tag)
	}
	return t.String(), nil
}

// Messages returns a copy of the catalog's messages, by id.
func (c *Catalog) Messages() map[string]string { return maps.Clone(c.msgs) }

// Has says whether the catalog has a message (plural messages under their bare id too).
func (c *Catalog) Has(id string) bool {
	if _, ok := c.msgs[id]; ok {
		return true
	}
	_, ok := c.msgs[id+"#other"]
	return ok
}

// Overrides layers messages over a catalog (a theme's strings), without changing it.
type Overrides []map[string]string

// lookup finds a message: in the overrides (the last one first), then the catalog, then the
// source catalog. A missing message is its id.
func (c *Catalog) lookup(id string, o Overrides) string {
	for i := len(o) - 1; i >= 0; i-- {
		if v, ok := o[i][id]; ok {
			return v
		}
	}
	if v, ok := c.msgs[id]; ok {
		return v
	}
	if src := Get(Source); src != nil && src != c {
		if v, ok := src.msgs[id]; ok {
			return v
		}
	}
	return id
}

// T formats a message with placeholders, given as name, value pairs.
func (c *Catalog) T(id string, o Overrides, vars ...string) string {
	return fill(c.lookup(id, o), vars)
}

// N formats a plural message for the number n (which fills {n}), with more placeholders as
// name, value pairs.
func (c *Catalog) N(id string, n int, o Overrides, vars ...string) string {
	key := id + "#" + c.PluralForm(n)
	text := c.lookup(key, o)
	if text == key {
		text = c.lookup(id+"#other", o)
	}
	return fill(text, append([]string{"n", strconv.Itoa(n)}, vars...))
}

// PluralForm is the CLDR plural category of an integer in the catalog's language: "zero",
// "one", "two", "few", "many" or "other".
func (c *Catalog) PluralForm(n int) string {
	if n < 0 {
		n = -n
	}
	return formName(plural.Cardinal.MatchPlural(c.tag, n%10000000, 0, 0, 0, 0))
}

func formName(f plural.Form) string {
	switch f {
	case plural.Zero:
		return "zero"
	case plural.One:
		return "one"
	case plural.Two:
		return "two"
	case plural.Few:
		return "few"
	case plural.Many:
		return "many"
	}
	return "other"
}

// PluralForms lists the plural categories integers take in the catalog's language: every
// form a plural message must have there.
func (c *Catalog) PluralForms() []string {
	seen := map[string]bool{}
	for n := 0; n <= 1000; n++ {
		seen[c.PluralForm(n)] = true
	}
	var out []string
	for _, f := range []string{"zero", "one", "two", "few", "many", "other"} {
		if seen[f] {
			out = append(out, f)
		}
	}
	return out
}

func fill(s string, vars []string) string {
	if len(vars) < 2 || !strings.Contains(s, "{") {
		return s
	}
	pairs := make([]string, 0, len(vars))
	for i := 0; i+1 < len(vars); i += 2 {
		pairs = append(pairs, "{"+vars[i]+"}", vars[i+1])
	}
	return strings.NewReplacer(pairs...).Replace(s)
}

// Matcher picks the best of a set of enabled locales for a list of preferences.
type Matcher struct {
	tags []string
	m    language.Matcher
}

// NewMatcher matches against the enabled locales (canonical shipped tags), the first being
// the one to fall back to.
func NewMatcher(enabled []string) *Matcher {
	ts := make([]language.Tag, len(enabled))
	for i, t := range enabled {
		ts[i] = language.Make(t)
	}
	return &Matcher{tags: slices.Clone(enabled), m: language.NewMatcher(ts)}
}

// Match returns the enabled locale that best fits the preferences (language tags, most
// preferred first), and false when none fits at all. Malformed tags are skipped.
func (m *Matcher) Match(prefs ...language.Tag) (string, bool) {
	if len(prefs) == 0 {
		return "", false
	}
	_, i, conf := m.m.Match(prefs...)
	if conf == language.No || i < 0 || i >= len(m.tags) {
		return "", false
	}
	return m.tags[i], true
}

// ParseList reads a space-separated list of language tags (OpenID Connect ui_locales),
// skipping malformed ones. At most 16 are read.
func ParseList(s string) []language.Tag {
	var out []language.Tag
	for _, f := range strings.Fields(s) {
		if len(out) == 16 {
			break
		}
		if t, err := language.Parse(f); err == nil {
			out = append(out, t)
		}
	}
	return out
}

// ParseAcceptLanguage reads an Accept-Language header, most preferred first; a malformed
// header is no preference.
func ParseAcceptLanguage(h string) []language.Tag {
	if len(h) > 1024 {
		return nil
	}
	tags, _, err := language.ParseAcceptLanguage(h)
	if err != nil {
		return nil
	}
	if len(tags) > 16 {
		tags = tags[:16]
	}
	return tags
}
