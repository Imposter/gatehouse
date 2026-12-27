// Package theme loads the themes that dress the pages and emails.
package theme

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/Imposter/gatehouse/internal/i18n"
)

// DefaultName is the built-in theme, which every other one builds on.
const DefaultName = "default"

//go:embed themes
var builtinThemes embed.FS

// File is a theme.json. A theme is a folder with one, an optional logo and an optional extra
// stylesheet:
//
//	{
//	  "name": "Cairn",
//	  "extends": "default",
//	  "logo": "logo.svg", "logo_dark": "logo-dark.svg", "favicon": "favicon.png",
//	  "tokens":      {"color-primary": "#0b7a5a", "radius": "6px"},
//	  "dark_tokens": {"color-primary": "#4fd1a5"},
//	  "strings":     {"login.title": "Sign in to Cairn", "de": {"login.title": "Bei Cairn anmelden"}},
//	  "css": "extra.css"
//	}
//
// A string in "strings" overrides that message in every language; a map under a locale's tag
// overrides messages in that language only, over the plain ones.
//
// Tokens become CSS custom properties (--gh-color-primary, ...) in /theme/<name>/theme.css,
// so themes need no inline styles and the pages keep a strict Content-Security-Policy.
type File struct {
	Name       string            `json:"name"`
	Extends    string            `json:"extends"`
	Logo       string            `json:"logo"`
	LogoDark   string            `json:"logo_dark"`
	Favicon    string            `json:"favicon"`
	Tokens     map[string]string `json:"tokens"`
	DarkTokens map[string]string `json:"dark_tokens"`
	Strings    Strings           `json:"strings"`
	CSS        string            `json:"css"`
}

// Strings are a theme's overrides of the UI's (and emails') messages.
type Strings struct {
	All      map[string]string            // open-ended: message id -> text, in every language
	ByLocale map[string]map[string]string // open-ended: locale -> message id -> text
}

func (t *Strings) UnmarshalJSON(b []byte) error {
	// Open-ended: a key is a message id (with a text) or a locale (with a map of texts).
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return fmt.Errorf("strings: %w", err)
	}
	t.All, t.ByLocale = map[string]string{}, map[string]map[string]string{}
	for k, v := range raw {
		var text string
		if err := json.Unmarshal(v, &text); err == nil {
			t.All[k] = text
			continue
		}
		var texts map[string]string
		if err := json.Unmarshal(v, &texts); err != nil {
			return fmt.Errorf("strings.%s: give a text, or (under a locale) a map of texts by message id", k)
		}
		tag, err := i18n.Canonical(k)
		if err != nil || i18n.Get(tag) == nil {
			return fmt.Errorf("strings.%s: not a shipped locale (%s)", k, strings.Join(i18n.Shipped(), ", "))
		}
		if t.ByLocale[tag] == nil {
			t.ByLocale[tag] = map[string]string{}
		}
		maps.Copy(t.ByLocale[tag], texts)
	}
	return nil
}

func (t Strings) clone() Strings {
	out := Strings{All: maps.Clone(t.All), ByLocale: map[string]map[string]string{}}
	if out.All == nil {
		out.All = map[string]string{}
	}
	for k, v := range t.ByLocale {
		out.ByLocale[k] = maps.Clone(v)
	}
	return out
}

// merge layers u over t.
func (t *Strings) merge(u Strings) {
	maps.Copy(t.All, u.All)
	for k, v := range u.ByLocale {
		if t.ByLocale[k] == nil {
			t.ByLocale[k] = map[string]string{}
		}
		maps.Copy(t.ByLocale[k], v)
	}
}

// Theme is a theme with everything it inherits merged in.
type Theme struct {
	// ID is the name of its folder.
	ID   string
	File File
	// CSS is its generated stylesheet.
	CSS []byte
	// Version changes when CSS does.
	Version  string
	fsys     fs.FS
	cssExtra []byte
	assets   map[string]fs.FS // file name -> folder that has it (own or inherited)
}

// Set is every theme there is, by name.
type Set struct{ themes map[string]*Theme }

// NewSet is a set of the given themes.
func NewSet(themes ...*Theme) *Set {
	s := &Set{themes: map[string]*Theme{}}
	for _, t := range themes {
		s.themes[t.ID] = t
	}
	return s
}

// Has reports whether there is a theme of this name.
func (t *Set) Has(name string) bool { _, ok := t.themes[name]; return ok }

// Get is the theme of this name, or the default one.
func (t *Set) Get(name string) *Theme {
	if th, ok := t.themes[name]; ok {
		return th
	}
	return t.themes[DefaultName]
}

// Overrides are the theme's messages for one language, the locale's own last (they win).
func (t *Theme) Overrides(locale string) i18n.Overrides {
	if t == nil {
		return nil
	}
	return i18n.Overrides{t.File.Strings.All, t.File.Strings.ByLocale[locale]}
}

// Asset reads one of the files the theme names (a logo, the favicon), its own or inherited.
func (t *Theme) Asset(name string) ([]byte, bool) {
	fsys, ok := t.assets[name]
	if !ok || !assetNameRe.MatchString(name) {
		return nil, false
	}
	b, err := fs.ReadFile(fsys, name)
	return b, err == nil
}

var (
	themeNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	tokenNameRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)
	assetNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
)

func validToken(name, value string) error {
	if !tokenNameRe.MatchString(name) {
		return fmt.Errorf("invalid token name %q", name)
	}
	if strings.ContainsAny(value, ";{}<>\\\n\r") || strings.Contains(strings.ToLower(value), "url(") || len(value) > 256 {
		return fmt.Errorf("token %s: value not allowed (no ; { } < > \\, newlines or url())", name)
	}
	return nil
}

// Load reads the built-in themes and those in dir ("" for none).
func Load(dir string) (*Set, error) {
	raw := map[string]*Theme{}
	builtin, _ := fs.Sub(builtinThemes, "themes")
	read := func(fsys fs.FS, root string) error {
		entries, err := fs.ReadDir(fsys, root)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			if !themeNameRe.MatchString(e.Name()) {
				return fmt.Errorf("theme folder %q: use lowercase letters, digits, - and _", e.Name())
			}
			sub, _ := fs.Sub(fsys, path.Join(root, e.Name()))
			b, err := fs.ReadFile(sub, "theme.json")
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				return err
			}
			var tf File
			dec := json.NewDecoder(bytes.NewReader(b))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&tf); err != nil {
				return fmt.Errorf("theme %s: %w", e.Name(), err)
			}
			raw[e.Name()] = &Theme{ID: e.Name(), File: tf, fsys: sub}
		}
		return nil
	}
	if err := read(builtin, "."); err != nil {
		return nil, err
	}
	if dir != "" {
		if err := read(os.DirFS(dir), "."); err != nil {
			return nil, fmt.Errorf("themes_dir: %w", err)
		}
	}
	set := NewSet()
	var resolve func(name string, seen []string) (*Theme, error)
	resolve = func(name string, seen []string) (*Theme, error) {
		if t, ok := set.themes[name]; ok {
			return t, nil
		}
		t, ok := raw[name]
		if !ok {
			return nil, fmt.Errorf("theme %q not found", name)
		}
		if slices.Contains(seen, name) {
			return nil, fmt.Errorf("theme %s: extends loop", name)
		}
		parentName := t.File.Extends
		if parentName == "" && name != DefaultName {
			parentName = DefaultName
		}
		merged := File{Tokens: map[string]string{}, DarkTokens: map[string]string{}, Strings: Strings{}.clone()}
		t.assets = map[string]fs.FS{}
		var parentCSS []byte
		if parentName != "" {
			parent, err := resolve(parentName, append(seen, name))
			if err != nil {
				return nil, fmt.Errorf("theme %s: %w", name, err)
			}
			merged = parent.File
			merged.Tokens, merged.DarkTokens, merged.Strings = maps.Clone(parent.File.Tokens), maps.Clone(parent.File.DarkTokens), parent.File.Strings.clone()
			maps.Copy(t.assets, parent.assets)
			parentCSS = parent.cssExtra
		}
		f := t.File
		maps.Copy(merged.Tokens, f.Tokens)
		maps.Copy(merged.DarkTokens, f.DarkTokens)
		merged.Strings.merge(f.Strings)
		for _, a := range []*string{&f.Logo, &f.LogoDark, &f.Favicon} {
			if *a == "" {
				continue
			}
			if !assetNameRe.MatchString(*a) {
				return nil, fmt.Errorf("theme %s: invalid asset name %q", name, *a)
			}
			if _, err := fs.Stat(t.fsys, *a); err != nil {
				return nil, fmt.Errorf("theme %s: %w", name, err)
			}
			t.assets[*a] = t.fsys
		}
		if f.Logo != "" {
			merged.Logo = f.Logo
		}
		if f.LogoDark != "" {
			merged.LogoDark = f.LogoDark
		}
		if f.Favicon != "" {
			merged.Favicon = f.Favicon
		}
		if f.Name != "" {
			merged.Name = f.Name
		}
		merged.Extends, merged.CSS = parentName, f.CSS
		for k, v := range merged.Tokens {
			if err := validToken(k, v); err != nil {
				return nil, fmt.Errorf("theme %s: %w", name, err)
			}
		}
		for k, v := range merged.DarkTokens {
			if err := validToken(k, v); err != nil {
				return nil, fmt.Errorf("theme %s: %w", name, err)
			}
		}
		var extra []byte
		if f.CSS != "" {
			if !assetNameRe.MatchString(f.CSS) || !strings.HasSuffix(f.CSS, ".css") {
				return nil, fmt.Errorf("theme %s: css must be a .css file in the theme folder", name)
			}
			b, err := fs.ReadFile(t.fsys, f.CSS)
			if err != nil {
				return nil, fmt.Errorf("theme %s: %w", name, err)
			}
			extra = b
		}
		t.File = merged
		t.CSS = renderCSS(merged, append(parentCSS, extra...))
		sum := sha256.Sum256(t.CSS)
		t.Version = hex.EncodeToString(sum[:6])
		t.cssExtra = append(parentCSS, extra...)
		set.themes[name] = t
		return t, nil
	}
	for name := range raw {
		if _, err := resolve(name, nil); err != nil {
			return nil, err
		}
	}
	return set, nil
}

func renderCSS(f File, extra []byte) []byte {
	var b bytes.Buffer
	b.WriteString("/* generated by gatehouse */\n:root {\n")
	for _, k := range slices.Sorted(maps.Keys(f.Tokens)) {
		fmt.Fprintf(&b, "  --gh-%s: %s;\n", k, f.Tokens[k])
	}
	b.WriteString("}\n")
	if len(f.DarkTokens) > 0 {
		b.WriteString("@media (prefers-color-scheme: dark) {\n  :root {\n")
		for _, k := range slices.Sorted(maps.Keys(f.DarkTokens)) {
			fmt.Fprintf(&b, "    --gh-%s: %s;\n", k, f.DarkTokens[k])
		}
		b.WriteString("  }\n}\n")
	}
	b.Write(extra)
	return b.Bytes()
}
