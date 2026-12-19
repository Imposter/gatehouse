package catalogen

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Imposter/gatehouse/internal/config"
)

// The config package's directory, from this one.
const configDir = ".."

// Every field of the config file has a label and help.
func TestEveryFieldDocumented(t *testing.T) {
	_, problems, err := Build(configDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(problems) > 0 {
		t.Fatalf(`%d fields have no "Label: help." doc comment:
  %s`, len(problems), strings.Join(problems, "\n  "))
	}
}

// catalog.json is what the comments and tags make now.
func TestCatalogUpToDate(t *testing.T) {
	cat, problems, err := Build(configDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(problems) > 0 {
		t.Skip("TestEveryFieldDocumented fails first")
	}
	want, err := Encode(cat)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(want, config.CatalogJSON()) {
		t.Fatal("internal/config/catalog.json is out of date: run go generate ./internal/config")
	}
	en, err := EncodeMessages(Messages(cat))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(configDir, LocaleDir, "en.json")); err != nil || !bytes.Equal(got, en) {
		t.Fatal("ui/locales/config/en.json is out of date: run go generate ./internal/config")
	}
	js, err := JSONSchema(cat)
	if err != nil {
		t.Fatal(err)
	}
	for file, want := range map[string][]byte{ReferenceFile: Reference(cat), JSONSchemaFile: js} {
		if got, err := os.ReadFile(filepath.Join(configDir, file)); err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s is out of date: run go generate ./internal/config", strings.TrimPrefix(file, "../../"))
		}
	}
}

// The catalogue has a field for each of the schema's, and no other.
func TestFieldsMatchSchema(t *testing.T) {
	var want []string
	var walkSchema func(fs []config.Field, path string)
	walkSchema = func(fs []config.Field, path string) {
		for _, f := range fs {
			p := f.Name
			if path != "" {
				p = path + "." + f.Name
			}
			want = append(want, p)
			sub := f
			for {
				switch {
				case sub.Item != nil:
					p += ".[]"
					sub = *sub.Item
					continue
				case sub.Value != nil:
					p += ".*"
					sub = *sub.Value
					continue
				}
				break
			}
			walkSchema(sub.Fields, p)
		}
	}
	walkSchema(config.Schema(nil), "")
	var got []string
	for _, f := range Fields() {
		got = append(got, f.Path)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("catalogue fields differ from the schema's:\n got %v\nwant %v", got, want)
	}
}

func TestParse(t *testing.T) {
	for _, c := range []struct{ in, label, help string }{
		{"Lock duration: how long.\n", "", ""},
		{"Lock duration: How long it stays locked.\n", "Lock duration", "How long it stays locked."},
		{"Lock duration: How long\nit stays locked.\n\nNotes for developers.\n", "Lock duration", "How long it stays locked."},
		{"MaxFailures is how many.\n", "", ""},
		{"lock: Lower case.\n", "", ""},
		{"Lock: No stop\n", "", ""},
		{"URL: `https://` only, as `url:` reads it.\n", "URL", "`https://` only, as `url:` reads it."},
	} {
		label, help, err := Parse(c.in)
		if c.label == "" {
			if err == nil {
				t.Errorf("Parse(%q) = %q, %q; want an error", c.in, label, help)
			}
			continue
		}
		if err != nil || label != c.label || help != c.help {
			t.Errorf("Parse(%q) = %q, %q, %v; want %q, %q", c.in, label, help, err, c.label, c.help)
		}
	}
}

var anchorRe = regexp.MustCompile(`(?m)^#+ (.+)$`)

// anchors are a Markdown file's heading anchors, as GitHub makes them.
func anchors(t *testing.T, file string) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", file))
	if err != nil {
		t.Fatalf("docs: %v", err)
	}
	var out []string
	for _, m := range anchorRe.FindAllStringSubmatch(string(b), -1) {
		h := strings.ToLower(strings.TrimSpace(m[1]))
		var a strings.Builder
		for _, r := range h {
			switch {
			case r == ' ':
				a.WriteRune('-')
			case r == '-' || r == '_' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
				a.WriteRune(r)
			}
		}
		out = append(out, a.String())
	}
	return out
}

// Each tag's value makes sense for its field.
func TestTags(t *testing.T) {
	top := config.SettingKeys()
	fields := Fields()
	byPath := map[string]Field{}
	for _, f := range fields {
		byPath[f.Path] = f
	}
	docAnchors := map[string][]string{}
	for _, f := range fields {
		for _, name := range []string{"default", "min", "max"} {
			v, ok := f.Tag.Lookup(name)
			if !ok {
				continue
			}
			if err := valueFits(f.Kind, v, name == "default"); err != "" {
				t.Errorf("%s: %s %q: %s", f.Path, name, v, err)
			}
		}
		if f.Tag.Get("unit") != "" && f.Kind != config.KindInt && f.Kind != config.KindFloat {
			t.Errorf("%s: unit is for numbers", f.Path)
		}
		if n := f.Tag.Get("needs"); n != "" && !slices.Contains(top, n) {
			t.Errorf("%s: needs %q is not a setting", f.Path, n)
		}
		if file := f.Tag.Get("file"); file != "" {
			parent := f.Path[:strings.LastIndexByte(f.Path, '.')+1]
			if _, ok := byPath[parent+file]; !ok {
				t.Errorf("%s: file %q is not a field beside it", f.Path, file)
			}
		}
		if d := f.Tag.Get("docs"); d != "" {
			file, anchor, _ := strings.Cut(d, "#")
			if _, ok := docAnchors[file]; !ok {
				docAnchors[file] = anchors(t, file)
			}
			if anchor != "" && !slices.Contains(docAnchors[file], anchor) {
				t.Errorf("%s: docs %q: docs/%s has no such heading", f.Path, d, file)
			}
		}
	}
}

// valueFits says why a tag's value doesn't suit a field of kind ("" if it does).
func valueFits(kind, v string, isDefault bool) string {
	switch kind {
	case config.KindInt:
		if _, err := strconv.ParseInt(v, 10, 64); err != nil {
			return "not a whole number"
		}
	case config.KindFloat:
		if _, err := strconv.ParseFloat(v, 64); err != nil {
			return "not a number"
		}
	case config.KindDuration:
		if _, err := time.ParseDuration(v); err != nil {
			return "not a duration"
		}
	case config.KindBool:
		if !isDefault {
			return "booleans have no limits"
		}
		if v != "true" && v != "false" {
			return "not true or false"
		}
	case config.KindString, config.KindList, config.KindAny:
		if !isDefault {
			return "limits are for numbers and durations"
		}
	default:
		return "objects and mappings have no default or limits"
	}
	return ""
}

// unobservable are fields whose default the loader makes from where it runs, so a minimal
// file can't show it as the tag writes it.
var unobservable = map[string]string{
	"issuer":           "required: the file sets it",
	"data_dir":         "made absolute against the config file's directory",
	"database":         "a file in data_dir",
	"signing.keys_dir": "a directory in data_dir",
	"passkeys.rp_id":   "the issuer's host",
	"secret_key_file":  "a file in data_dir",
	"cimd.enabled":     "on exactly when allowed_hosts is set",
}

// A default tag says what the loader does with the field left out, where a file with only
// an issuer shows it; and every default such a file shows has a tag.
func TestDefaultsMatchLoader(t *testing.T) {
	c, err := config.Parse([]byte("issuer: https://auth.example.com\n"), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root := reflect.ValueOf(c).Elem()
	for _, f := range Fields() {
		if strings.Contains(f.Path, "[]") || strings.Contains(f.Path, "*") || unobservable[f.Path] != "" {
			continue
		}
		v, ok := valueAt(root, f.Path)
		if !ok {
			continue
		}
		got, ok := scalar(v)
		if !ok {
			continue
		}
		tag, has := f.Tag.Lookup("default")
		switch {
		case got == "" && has:
			// A default the loader applies only with more of the file set.
		case got != "" && !has:
			t.Errorf(`%s: the loader defaults it to %s: add default:"%s"`, f.Path, got, got)
		case got != "" && !sameValue(f.Kind, tag, got):
			t.Errorf("%s: default tag %q, but the loader makes it %s", f.Path, tag, got)
		}
	}
}

// valueAt is the value at a path of plain keys in a Config, if every step is set.
func valueAt(v reflect.Value, path string) (reflect.Value, bool) {
	for _, key := range strings.Split(path, ".") {
		for v.Kind() == reflect.Pointer {
			if v.IsNil() {
				return v, false
			}
			v = v.Elem()
		}
		if v.Kind() != reflect.Struct {
			return v, false
		}
		next, ok := fieldByKey(v, key)
		if !ok {
			return v, false
		}
		v = next
	}
	return v, true
}

func fieldByKey(v reflect.Value, key string) (reflect.Value, bool) {
	t := v.Type()
	for i := range t.NumField() {
		sf := t.Field(i)
		if !sf.IsExported() {
			continue
		}
		name, opts, _ := strings.Cut(sf.Tag.Get("yaml"), ",")
		if slices.Contains(strings.Split(opts, ","), "inline") {
			inl := v.Field(i)
			for inl.Kind() == reflect.Pointer {
				if inl.IsNil() {
					break
				}
				inl = inl.Elem()
			}
			if inl.Kind() == reflect.Struct {
				if got, ok := fieldByKey(inl, key); ok {
					return got, true
				}
			}
			continue
		}
		if name == "" {
			name = strings.ToLower(sf.Name)
		}
		if name == key {
			return v.Field(i), true
		}
	}
	return v, false
}

// scalar is a scalar value as a tag writes it ("" for the zero value), and whether v is a
// scalar.
func scalar(v reflect.Value) (string, bool) {
	pointer := v.Kind() == reflect.Pointer
	if pointer {
		if v.IsNil() {
			return "", true
		}
		v = v.Elem()
	}
	if v.Type() == durationType {
		if v.Int() == 0 {
			return "", true
		}
		return shortDuration(time.Duration(v.Int())), true
	}
	switch v.Kind() {
	case reflect.String:
		return v.String(), true
	case reflect.Bool:
		if !v.Bool() && !pointer {
			return "", true // a plain bool left out is false, which needs no tag
		}
		return strconv.FormatBool(v.Bool()), true
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		if v.Int() == 0 {
			return "", true
		}
		return strconv.FormatInt(v.Int(), 10), true
	case reflect.Float32, reflect.Float64:
		if v.Float() == 0 {
			return "", true
		}
		return strconv.FormatFloat(v.Float(), 'g', -1, 64), true
	}
	return "", false
}

// shortDuration is d as a person writes it: 15m, not 15m0s.
func shortDuration(d time.Duration) string {
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

func sameValue(kind, tag, got string) bool {
	switch kind {
	case config.KindDuration:
		a, err1 := time.ParseDuration(tag)
		b, err2 := time.ParseDuration(got)
		return err1 == nil && err2 == nil && a == b
	case config.KindFloat:
		a, err1 := strconv.ParseFloat(tag, 64)
		b, err2 := strconv.ParseFloat(got, 64)
		return err1 == nil && err2 == nil && a == b
	}
	return tag == got
}
