package server

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Imposter/gatehouse/internal/config"
	"gopkg.in/yaml.v3"
)

func readFile(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func settingOf(t *testing.T, out settingsResponse, key string) settingView {
	t.Helper()
	for _, s := range out.Settings {
		if s.Key == key {
			return s
		}
	}
	t.Fatalf("no setting %s", key)
	return settingView{}
}

func TestSettingsEdit(t *testing.T) {
	e := newEnv(t, "#configfile\n")
	var out settingsResponse
	e.mustAdmin(200, "GET", "/settings", nil).into(&out)
	if !out.Editable || out.Multi || out.Hash == "" || len(out.Realms) != 1 || out.YAML == "" {
		t.Fatalf("settings: %+v", out)
	}
	up := settingOf(t, out, "upstreams")
	if up.Source != "top" || !strings.Contains(up.TopYAML, redactedValue) || strings.Contains(up.TopYAML, "upstream-secret") {
		t.Errorf("upstreams: %+v", up)
	}
	if s := settingOf(t, out, "listen"); s.Scope != "server" || !s.Restart || s.Source != "default" || s.Effective == "" {
		t.Errorf("listen: %+v", s)
	}
	if s := settingOf(t, out, "clients"); s.Locked != "elsewhere" {
		t.Errorf("clients: %+v", s)
	}
	if s := settingOf(t, out, "admin"); !strings.Contains(s.TopYAML, "sha256:") {
		t.Errorf("a hash is shown: %+v", s)
	}

	change := func(key, src string) settingChange {
		return settingChange{Key: key, At: "top", YAML: src, Hash: out.Hash}
	}
	// A preview: the diff, and what the file would say.
	var p settingPreview
	e.mustAdmin(200, "POST", "/settings/preview", change("passkeys", "enabled: false\nrp_name: Example\n")).into(&p)
	if !strings.Contains(p.Diff, "rp_name: Example}") || strings.Count(p.Diff, "\n+") != 2 || p.Problem != "" {
		t.Errorf("preview: %+v", p)
	}
	e.mustAdmin(200, "POST", "/settings/preview", change("local", "signup: sometimes\n")).into(&p)
	if p.Problem == "" {
		t.Error("an invalid value previews without a problem")
	}
	raw, _ := os.ReadFile(e.configFile)

	// The upstream renamed, its secret kept as [redacted].
	edited := strings.Replace(up.TopYAML, "name: Test IdP", "name: Our IdP", 1)
	reloads := e.reloads
	var res struct {
		Changed bool   `json:"changed"`
		Hash    string `json:"hash"`
		Restart bool   `json:"restart_required"`
	}
	e.mustAdmin(200, "PUT", "/settings", change("upstreams", edited)).into(&res)
	cfg, err := config.Load(e.configFile)
	if err != nil || !res.Changed || res.Hash == out.Hash || e.reloads != reloads+1 {
		t.Fatalf("save: %v %+v", err, res)
	}
	if u := cfg.Upstreams[0]; u.Name != "Our IdP" || u.ClientSecret != "upstream-secret" {
		t.Errorf("upstream after the save: %q %q", u.Name, u.ClientSecret)
	}
	if !strings.Contains(string(readFile(t, e.configFile)), "#configfile") {
		t.Error("the file's comment is gone")
	}

	// Refused: made against the file before, a secret typed in, an invalid value, the
	// settings with pages of their own.
	for _, c := range []struct {
		change settingChange
		status int
		code   string
	}{
		{change("passkeys", "rp_name: X\n"), 409, "stale"},
		{settingChange{Key: "upstreams", At: "top", YAML: strings.Replace(edited, redactedValue, "typed-secret", 1), Hash: res.Hash}, 400, "secret_value"},
		{settingChange{Key: "local", At: "top", YAML: "signup: sometimes\n", Hash: res.Hash}, 400, "invalid_definition"},
		{settingChange{Key: "clients", At: "top", YAML: "[]\n", Hash: res.Hash}, 409, "managed_elsewhere"},
		{settingChange{Key: "local", At: "realm", YAML: "signup: open\n", Hash: res.Hash}, 400, "invalid_scope"},
	} {
		if st, r := e.admin("PUT", "/settings", c.change); st != c.status || r.Error != c.code {
			t.Errorf("%s %s: %d %s %s", c.change.Key, c.change.YAML, st, r.Error, r.Description)
		}
	}
	if now := readFile(t, e.configFile); string(now) == string(raw) {
		t.Error("the save didn't change the file")
	}

	// A setting that needs a restart is saved, not applied.
	reloads = e.reloads
	e.mustAdmin(200, "PUT", "/settings", settingChange{Key: "listen", At: "top", YAML: "\":9999\"\n", Hash: res.Hash}).into(&res)
	if !res.Restart || e.reloads != reloads {
		t.Errorf("listen: %+v, %d reloads", res, e.reloads-reloads)
	}
}

// With a realms list, a setting is the realm's own or every realm's.
func TestSettingsRealms(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "gatehouse.yaml")
	src := `data_dir: ` + dir + `
local: {signup: invite}
passkeys: {rp_name: Everyone}
realms:
  - id: default
    issuer: http://localhost:8080
  - id: acme
    issuer: http://localhost:8080/acme
    local: {signup: open}
`
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	s := withConfig(&Server{configFile: path}, cfg.Realm("acme"))
	w := httptest.NewRecorder()
	s.adminSettings(w, httptest.NewRequest("GET", "/", nil))
	var out settingsResponse
	r := reply{t: t, body: w.Body.Bytes()}
	r.into(&out)
	if !out.Multi || len(out.Realms) != 2 || out.Realms[1].Console != "http://localhost:8080/acme/admin/" {
		t.Fatalf("realms: %+v", out.Realms)
	}
	if l := settingOf(t, out, "local"); l.Source != "realm" || !strings.Contains(l.RealmYAML, "open") || !strings.Contains(l.TopYAML, "invite") {
		t.Errorf("local: %+v", l)
	}
	if p := settingOf(t, out, "passkeys"); p.Source != "top" || p.RealmYAML != "" {
		t.Errorf("passkeys: %+v", p)
	}
	if i := settingOf(t, out, "issuer"); i.Scope != "realm" || i.Source != "realm" || i.TopYAML != "" {
		t.Errorf("issuer: %+v", i)
	}
	// The realm's own change lands in its entry; a server setting can't be the realm's.
	_, _, diff, err := s.planSetting(settingChange{Key: "passkeys", At: "realm", YAML: "rp_name: Acme\n", Hash: out.Hash})
	if err != nil || !strings.Contains(diff, "+    passkeys:") {
		t.Errorf("realm change: %v\n%s", err, diff)
	}
	if _, _, _, err := s.planSetting(settingChange{Key: "listen", At: "realm", YAML: "\":1\"\n", Hash: out.Hash}); err == nil {
		t.Error("listen in a realm")
	}
	if _, _, _, err := s.planSetting(settingChange{Key: "issuer", At: "top", YAML: "http://x\n", Hash: out.Hash}); err == nil {
		t.Error("issuer at the top level of a file with realms")
	}
}

func TestUnflow(t *testing.T) {
	var n yaml.Node
	if err := yaml.Unmarshal([]byte("a: [https://x.example/cb]\nb: [one, two]\nc: {enabled: true}\n"), &n); err != nil {
		t.Fatal(err)
	}
	unflow(&n)
	if got, want := nodeYAML(&n), "a:\n  - https://x.example/cb\nb: [one, two]\nc: {enabled: true}\n"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
