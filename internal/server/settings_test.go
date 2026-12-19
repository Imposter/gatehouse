package server

import (
	"maps"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/i18n"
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
	// The same problem, at its field.
	if len(p.Problems) != 1 || config.PathText(p.Problems[0].Path) != "local.signup" || p.Problems[0].Code != config.ProblemNotOption {
		t.Errorf("problems: %+v", p.Problems)
	}
	p = settingPreview{}
	e.mustAdmin(200, "POST", "/settings/preview", change("lockout", "duraton: 1h\n")).into(&p)
	if len(p.Problems) != 1 || p.Problems[0].Code != config.ProblemUnknownField || p.Problems[0].Suggestion != "duration" {
		t.Errorf("a misspelt key: %+v", p.Problems)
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

	// A secret can become a reference to the server's environment; another value can't.
	t.Setenv("GATEHOUSE_TEST_UPSTREAM_SECRET", "from-the-environment")
	fromEnv := strings.Replace(edited, redactedValue, "${GATEHOUSE_TEST_UPSTREAM_SECRET}", 1)
	e.mustAdmin(200, "PUT", "/settings", settingChange{Key: "upstreams", At: "top", YAML: fromEnv, Hash: res.Hash}).into(&res)
	if cfg, err := config.Load(e.configFile); err != nil || cfg.Upstreams[0].ClientSecret != "from-the-environment" {
		t.Errorf("a secret from the environment: %v", err)
	}
	named := strings.Replace(edited, "name: Our IdP", "name: ${GATEHOUSE_TEST_UPSTREAM_NAME}", 1)
	if st, r := e.admin("PUT", "/settings", settingChange{Key: "upstreams", At: "top", YAML: named, Hash: res.Hash}); st != 409 || r.Error != "config_file" {
		t.Errorf("a reference in a name: %d %s %s", st, r.Error, r.Description)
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

// The settings' shapes, from the config types, with the server's secrets marked.
func TestSettingsSchema(t *testing.T) {
	e := newEnv(t, "")
	var out settingsSchema
	e.mustAdmin(200, "GET", "/settings/schema", nil).into(&out)
	byName := map[string]config.Field{}
	for _, f := range out.Settings {
		byName[f.Name] = f
	}
	if len(out.Settings) != len(config.SettingKeys()) {
		t.Fatalf("%d settings, want %d", len(out.Settings), len(config.SettingKeys()))
	}
	if f := byName["listen"]; f.Kind != config.KindString || !f.Restart {
		t.Errorf("listen: %+v", f)
	}
	up := byName["upstreams"]
	if up.Kind != config.KindList || up.Item == nil || up.Item.Kind != config.KindObject {
		t.Fatalf("upstreams: %+v", up)
	}
	secrets := map[string]bool{}
	for _, f := range up.Item.Fields {
		secrets[f.Name] = f.Secret
	}
	if !secrets["client_secret"] || secrets["client_secret_file"] || secrets["client_id"] {
		t.Errorf("upstream secrets: %v", secrets)
	}
	var signup config.Field
	for _, f := range byName["local"].Fields {
		if f.Name == "signup" {
			signup = f
		}
	}
	if len(signup.Enum) != 3 || len(signup.Options) != 3 || signup.Options[0].Label == "" {
		t.Errorf("local.signup: %+v", signup)
	}
	// Each field carries its words from the catalogue.
	if l := byName["lockout"]; l.Doc == nil || l.Label == "" || l.Help == "" {
		t.Errorf("lockout: no words: %+v", l)
	}
	for _, f := range byName["lockout"].Fields {
		if f.Doc == nil || f.Label == "" {
			t.Errorf("lockout.%s: no words", f.Name)
		}
		if f.Name == "duration" && (f.Default != "15m" || f.Max != "24h") {
			t.Errorf("lockout.duration: default %q, max %q", f.Default, f.Max)
		}
	}
}

// The config fields' words come in the asked language, matched to the offered ones, and
// in the default language when none is asked for or it isn't offered.
func TestSettingsWords(t *testing.T) {
	e := newEnv(t, "i18n: {default_locale: de, locales: [en, de, ja]}\n")
	for _, c := range []struct{ ask, want string }{
		{"", "de"}, {"ja", "ja"}, {"en-GB", "en"}, {"fr", "de"}, {"not a tag", "de"},
	} {
		var out settingsWords
		e.mustAdmin(200, "GET", "/settings/words?locale="+url.QueryEscape(c.ask), nil).into(&out)
		if out.Locale != c.want {
			t.Errorf("locale %q: got %q, want %q", c.ask, out.Locale, c.want)
		}
		if !maps.Equal(out.Words, i18n.ConfigWords(c.want)) {
			t.Errorf("locale %q: words differ from the %s catalog", c.ask, c.want)
		}
		if out.Words["field.lockout.label"] == "" {
			t.Errorf("locale %q: no label for lockout", c.ask)
		}
	}
}

// A key the secret pattern matches but whose value is a number isn't a secret: shown, and
// changed.
func TestSettingsNotSecrets(t *testing.T) {
	e := newEnv(t, "#configfile\n")
	var out settingsResponse
	e.mustAdmin(200, "GET", "/settings", nil).into(&out)
	if s := settingOf(t, out, "local"); !strings.Contains(s.Effective, "password_min_length: 10") {
		t.Errorf("local effective: %q", s.Effective)
	}
	var res struct {
		Changed bool `json:"changed"`
	}
	e.mustAdmin(200, "PUT", "/settings", settingChange{Key: "local", At: "top", YAML: "password_min_length: 14\n", Hash: out.Hash}).into(&res)
	if cfg, err := config.Load(e.configFile); err != nil || !res.Changed || cfg.Local.PasswordMinLength != 14 {
		t.Errorf("password_min_length: %v %+v", err, res)
	}
	e.mustAdmin(200, "GET", "/settings", nil).into(&out)
	if s := settingOf(t, out, "local"); !strings.Contains(s.TopYAML, "password_min_length: 14") {
		t.Errorf("local: %q", s.TopYAML)
	}
	for _, k := range []string{"client_secret", "password", "secret_key", "token_hash"} {
		if !isSecretKey(k) {
			t.Errorf("%s isn't a secret", k)
		}
	}
	for _, k := range []string{"password_min_length", "local_passwords", "passwords", "client_secret_file", "site_key"} {
		if isSecretKey(k) {
			t.Errorf("%s is a secret", k)
		}
	}
}

// The file's secrets aren't shown in a diff, in its context lines either.
func TestRedactText(t *testing.T) {
	src := "smtp:\n  host: mail.example.com\n  password: hunter2-not-real   # the relay's\n" +
		"sendgrid: {api_key: 'abc''xyz', from: a@example.com}\n" +
		"upstreams:\n  - id: x\n    client_secret: \"q\\\"z\"\n    client_secret_file: secrets/x\n" +
		"database: postgres://gh:pw-not-real@db/gh\n" +
		"admin:\n  token_hash: sha256:00\n  key: ${ADMIN_KEY}\n" +
		"signing:\n  private_key: |\n    line one\n    line two\n  default: ES256\n"
	got := string(redactText([]byte(src)))
	for _, leak := range []string{"hunter2", "abc", "xyz", `q\"z`, "pw-not-real", "line one", "line two"} {
		if strings.Contains(got, leak) {
			t.Errorf("%q shown:\n%s", leak, got)
		}
	}
	for _, kept := range []string{"# the relay's", "from: a@example.com", "client_secret_file: secrets/x", "sha256:00", "${ADMIN_KEY}", "default: ES256", "mail.example.com", "postgres://gh:redacted@db/gh"} {
		if !strings.Contains(got, kept) {
			t.Errorf("%q not kept:\n%s", kept, got)
		}
	}
}
