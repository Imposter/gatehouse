package config

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestFieldAt(t *testing.T) {
	fields := Schema(nil)
	for path, want := range map[string]string{
		"lockout.duration":              "lockout.duration",
		"upstreams[0].client_id":        "upstreams.[].client_id",
		"upstreams.[].client_id":        "upstreams.[].client_id",
		"clients[client_id=notes].name": "clients.[].name",
		`roles["app.admin"].emails`:     "roles.*.emails",
		"roles.*.groups":                "roles.*.groups",
		"local":                         "local",
		"signing.algorithms[]":          "signing.algorithms.[]",
	} {
		f, key, err := FieldAt(fields, path)
		if err != nil || key != want {
			t.Errorf("%s: %q %v, want %q", path, key, err, want)
			continue
		}
		if key == "lockout.duration" && (f.Doc == nil || f.Max != "24h") {
			t.Errorf("%s: %+v", path, f.Doc)
		}
	}
	for path, want := range map[string]string{
		"lockout.duraton":   `lockout has no field "duraton" (did you mean duration?)`,
		"lokcout":           `the file has no field "lokcout" (did you mean lockout?)`,
		"lockout.window[0]": "isn't a list",
		"":                  "no path",
	} {
		if _, _, err := FieldAt(fields, path); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", path, err, want)
		}
	}
}

// The JSON Schema has every setting, the realms list, and each field's words and limits.
func TestConfigJSONSchema(t *testing.T) {
	s := ConfigJSONSchema(Schema(nil))
	for _, k := range SettingKeys() {
		if s.Properties[k] == nil {
			t.Errorf("no %s", k)
		}
	}
	realm := s.Properties["realms"].Items
	if realm.Properties["id"] == nil || realm.Properties["listen"] != nil || realm.Properties["lockout"] == nil {
		t.Errorf("realms entry: %v", keysOf(realm.Properties))
	}
	mf := s.Properties["lockout"].Properties["max_failures"]
	if mf.Title == "" || mf.Description == "" || string(mf.Default) != "0" || len(mf.AnyOf) != 2 || *mf.AnyOf[0].Minimum != 0 {
		t.Errorf("lockout.max_failures: %+v", mf)
	}
	tls := s.Properties["smtp"].Properties["tls"]
	if len(tls.AnyOf) != 2 || len(tls.AnyOf[0].Enum) != 3 {
		t.Errorf("smtp.tls: %+v", tls)
	}
	if _, err := json.Marshal(s); err != nil {
		t.Fatal(err)
	}
}

func keysOf(m map[string]*JSONSchema) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
