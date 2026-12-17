package server

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"mime"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

//go:embed themes
var builtinThemes embed.FS

// A theme is a folder with theme.json, an optional logo and an optional extra stylesheet:
//
//	{
//	  "name": "Cairn",
//	  "extends": "default",
//	  "logo": "logo.svg", "logo_dark": "logo-dark.svg", "favicon": "favicon.png",
//	  "tokens":      {"color-primary": "#0b7a5a", "radius": "6px"},
//	  "dark_tokens": {"color-primary": "#4fd1a5"},
//	  "strings":     {"login.title": "Sign in to Cairn"},
//	  "css": "extra.css"
//	}
//
// Tokens become CSS custom properties (--gh-color-primary, ...) in /theme/<name>/theme.css,
// so themes need no inline styles and the pages keep a strict Content-Security-Policy.
type themeFile struct {
	Name       string            `json:"name"`
	Extends    string            `json:"extends"`
	Logo       string            `json:"logo"`
	LogoDark   string            `json:"logo_dark"`
	Favicon    string            `json:"favicon"`
	Tokens     map[string]string `json:"tokens"`
	DarkTokens map[string]string `json:"dark_tokens"`
	Strings    map[string]string `json:"strings"`
	CSS        string            `json:"css"`
}

type theme struct {
	id       string
	file     themeFile
	fsys     fs.FS
	css      []byte
	cssExtra []byte
	assets   map[string]fs.FS // file name -> folder that has it (own or inherited)
}

type themeSet struct{ themes map[string]*theme }

func (t *themeSet) has(name string) bool { _, ok := t.themes[name]; return ok }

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

func loadThemes(dir string) (*themeSet, error) {
	raw := map[string]*theme{}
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
			var tf themeFile
			dec := json.NewDecoder(bytes.NewReader(b))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&tf); err != nil {
				return fmt.Errorf("theme %s: %w", e.Name(), err)
			}
			raw[e.Name()] = &theme{id: e.Name(), file: tf, fsys: sub}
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
	set := &themeSet{themes: map[string]*theme{}}
	var resolve func(name string, seen []string) (*theme, error)
	resolve = func(name string, seen []string) (*theme, error) {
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
		parentName := t.file.Extends
		if parentName == "" && name != "default" {
			parentName = "default"
		}
		merged := themeFile{Tokens: map[string]string{}, DarkTokens: map[string]string{}, Strings: map[string]string{}}
		t.assets = map[string]fs.FS{}
		var parentCSS []byte
		if parentName != "" {
			parent, err := resolve(parentName, append(seen, name))
			if err != nil {
				return nil, fmt.Errorf("theme %s: %w", name, err)
			}
			merged = parent.file
			merged.Tokens, merged.DarkTokens, merged.Strings = maps.Clone(parent.file.Tokens), maps.Clone(parent.file.DarkTokens), maps.Clone(parent.file.Strings)
			maps.Copy(t.assets, parent.assets)
			parentCSS = parent.extraCSS()
		}
		f := t.file
		maps.Copy(merged.Tokens, f.Tokens)
		maps.Copy(merged.DarkTokens, f.DarkTokens)
		maps.Copy(merged.Strings, f.Strings)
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
		t.file = merged
		t.css = renderCSS(merged, append(parentCSS, extra...))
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

func (t *theme) extraCSS() []byte { return t.cssExtra }

func renderCSS(f themeFile, extra []byte) []byte {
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

func (s *Server) themeByName(name string) *theme {
	if t, ok := s.themes.themes[name]; ok {
		return t
	}
	return s.themes.themes["default"]
}

func (s *Server) handleThemeCSS(w http.ResponseWriter, r *http.Request) {
	t := s.themeByName(r.PathValue("name"))
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Write(t.css)
}

func (s *Server) handleThemeJSON(w http.ResponseWriter, r *http.Request) {
	t := s.themeByName(r.PathValue("name"))
	asset := func(name string) string {
		if name == "" {
			return ""
		}
		return s.cfg.URL("/theme/" + t.id + "/assets/" + name)
	}
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Header().Set("Content-Type", "application/json")
	writeJSONPublic(w, themeInfo{
		ID:         t.id,
		Name:       t.file.Name,
		Logo:       asset(t.file.Logo),
		LogoDark:   asset(t.file.LogoDark),
		Favicon:    asset(t.file.Favicon),
		Stylesheet: s.cfg.URL("/theme/" + t.id + "/theme.css"),
		Strings:    t.file.Strings,
	})
}

// themeInfo is a theme as the UI loads it.
type themeInfo struct {
	ID         string            `json:"id"`
	Name       string            `json:"name"`
	Logo       string            `json:"logo"`
	LogoDark   string            `json:"logo_dark"`
	Favicon    string            `json:"favicon"`
	Stylesheet string            `json:"stylesheet"`
	Strings    map[string]string `json:"strings"` // UI string overrides, by string key
}

func (s *Server) handleThemeAsset(w http.ResponseWriter, r *http.Request) {
	t := s.themeByName(r.PathValue("name"))
	name := r.PathValue("file")
	fsys, ok := t.assets[name]
	if !ok || !assetNameRe.MatchString(name) {
		http.NotFound(w, r)
		return
	}
	b, err := fs.ReadFile(fsys, name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	ctype := mime.TypeByExtension(filepath.Ext(name))
	if ctype == "" {
		ctype = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Cache-Control", "public, max-age=3600")
	// SVGs are served as images but can contain script; this keeps them inert.
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox")
	w.Write(b)
}
