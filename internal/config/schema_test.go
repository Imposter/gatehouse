package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// at finds the field at a path of the schema ("[]" for a list's item, "*" for a mapping's
// value).
func at(t *testing.T, fields []Field, path string) Field {
	t.Helper()
	var f *Field
	for i, part := range strings.Split(path, ".") {
		switch {
		case part == "[]" && f != nil && f.Item != nil:
			f = f.Item
		case part == "*" && f != nil && f.Value != nil:
			f = f.Value
		default:
			list := fields
			if i > 0 {
				list = f.Fields
			}
			j := slices.IndexFunc(list, func(x Field) bool { return x.Name == part })
			if j < 0 {
				t.Fatalf("%s: no %s", path, part)
			}
			f = &list[j]
		}
	}
	return *f
}

func TestSchema(t *testing.T) {
	s := Schema(func(k string) bool { return strings.Contains(k, "secret") })
	var names []string
	for _, f := range s {
		names = append(names, f.Name)
	}
	if !slices.Equal(names, SettingKeys()) {
		t.Fatalf("top-level keys %v, want %v", names, SettingKeys())
	}
	for path, kind := range map[string]string{
		"issuer":                    KindString,
		"signing":                   KindObject,
		"signing.algorithms":        KindList,
		"signing.algorithms.[]":     KindString,
		"local.enabled":             KindBool, // *bool
		"local.password_min_length": KindInt,
		"local.lockout":             KindDuration,
		"captcha.min_score":         KindFloat,
		"upstreams":                 KindList,
		"upstreams.[].id":           KindString,
		"roles":                     KindMap,
		"roles.*":                   KindObject,
		"admin.console":             KindObject, // *Console
	} {
		if f := at(t, s, path); f.Kind != kind {
			t.Errorf("%s: kind %s, want %s", path, f.Kind, kind)
		}
	}
	// An ,inline struct's fields are the struct's own.
	if f := at(t, s, "roles.*.emails"); f.Kind != KindList {
		t.Errorf("roles.*.emails (inline Access): %+v", f)
	}
	if f := at(t, s, "roles.*.includes"); f.Kind != KindList {
		t.Errorf("roles.*.includes: %+v", f)
	}
	if !at(t, s, "captcha.secret_key").Secret || at(t, s, "captcha.site_key").Secret {
		t.Error("secret: by the key")
	}
	if !at(t, s, "listen").Restart || at(t, s, "local").Restart {
		t.Error("restart: the RestartKeys")
	}
	if got := at(t, s, "local.signup").Enum; !slices.Equal(got, []string{"invite", "domains", "open"}) {
		t.Errorf("local.signup enum %v", got)
	}
	if got := at(t, s, "signing.default").Enum; !slices.Contains(got, "ES256") || !slices.Contains(got, "EdDSA") {
		t.Errorf("signing.default enum %v", got)
	}
	// Every enum is somewhere in the schema, on a string.
	for path, opts := range options {
		f := at(t, s, path)
		if f.Kind != KindString || len(f.Enum) == 0 || len(f.Options) != len(f.Enum) {
			t.Errorf("enum %s: %+v", path, f)
		}
		for _, o := range opts {
			if o.Value == "" || o.Label == "" || (o.Help != "" && !strings.HasSuffix(o.Help, ".")) {
				t.Errorf("%s: option %+v needs a value, a label and help that ends with a full stop", path, o)
			}
		}
	}
}

// Each enum's values are ones the config accepts.
func TestSchemaEnumsLoad(t *testing.T) {
	base := "issuer: https://id.example.com\ndata_dir: " + t.TempDir() + "\n"
	for _, v := range values(options["local.signup"]) {
		if v == "domains" {
			continue // needs email and domains
		}
		if _, err := Parse([]byte(base+"local: {signup: "+v+"}\n"), t.TempDir()); err != nil {
			t.Errorf("local.signup %s: %v", v, err)
		}
	}
	for _, v := range values(options["signing.default"]) {
		if _, err := Parse([]byte(base+"signing: {default: "+v+"}\n"), t.TempDir()); err != nil {
			t.Errorf("signing.default %s: %v", v, err)
		}
	}
	// What a list left out means is a value the file may say, and is what the code uses.
	for path, vs := range unsetLists {
		if path != "signing.algorithms" {
			t.Errorf("%s: no check", path)
			continue
		}
		cfg, err := Parse([]byte(base+"signing: {algorithms: ["+strings.Join(vs, ", ")+"]}\n"), t.TempDir())
		if err != nil {
			t.Fatalf("signing.algorithms: %v", err)
		}
		unset, err := Parse([]byte(base), t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(cfg.Signing.Algs(), unset.Signing.Algs()) {
			t.Errorf("signing.algorithms: %v, left out %v", cfg.Signing.Algs(), unset.Signing.Algs())
		}
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "captcha"), []byte("test-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, v := range values(options["captcha.on.[]"]) {
		if _, err := Parse([]byte(base+"captcha: {provider: turnstile, site_key: site-abc, secret_file: captcha, on: ["+v+"]}\n"), dir); err != nil {
			t.Errorf("captcha.on %s: %v", v, err)
		}
	}
}
