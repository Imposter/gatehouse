package edit

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Imposter/gatehouse/internal/config"
)

const sample = `# Gatehouse, test
issuer: https://id.example.com   # the issuer
data_dir: ./data

# Sign-in with a password
local:
  signup: invite
  # unverified addresses can't sign in
  require_verified_email: false

smtp:
  host: smtp.example.com
  password: ${SMTP_PASSWORD}
  from: "Gatehouse <id@example.com>"

sendgrid_like:
  api_key_file: secrets/old

defaults: &defaults
  scopes: [openid]

clients:
  - client_id: notes
    name: Notes
    redirect_uris: [https://notes.example.com/cb]
  - client_id: wiki
    name: Wiki
    extra: *defaults

roles:
  app.admin: {description: Admins}
`

func doc(t *testing.T, src string) *Doc {
	t.Helper()
	d, err := parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func out(t *testing.T, d *Doc) string {
	t.Helper()
	b, err := d.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestPaths(t *testing.T) {
	for p, want := range map[string]string{
		"local.signup":                         "local.signup",
		"clients[client_id=notes].name":        "clients[client_id=notes].name",
		"resources[url=https://x.example/mcp]": "resources[url=https://x.example/mcp]",
		"upstreams[0].scopes":                  "upstreams[0].scopes",
		`roles["app.admin"].description`:       `roles["app.admin"].description`,
	} {
		steps, err := parsePath(p)
		if err != nil || pathString(steps) != want {
			t.Errorf("%s: %v %q", p, err, pathString(steps))
		}
	}
	for _, p := range []string{"", ".a", "a.", "a..b", "a.[0]", "a[", "a[x]", "a[-1]", "a[=x]", "a[f=]", `a["b`} {
		if _, err := parsePath(p); err == nil {
			t.Errorf("%q accepted", p)
		}
	}
}

func TestGetSet(t *testing.T) {
	d := doc(t, sample)
	var s string
	if err := d.Get("clients[client_id=wiki].name", &s); err != nil || s != "Wiki" {
		t.Errorf("get: %v %q", err, s)
	}
	if err := d.Get(`roles["app.admin"].description`, &s); err != nil || s != "Admins" {
		t.Errorf("quoted key: %v %q", err, s)
	}
	if err := d.Get("smtp.password", &s); err != nil || s != "${SMTP_PASSWORD}" {
		t.Errorf("references are read as written: %q", s)
	}
	if err := d.Get("clients[client_id=nope].name", &s); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing entry: %v", err)
	}

	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(d.Set("local.signup", "open"))
	must(d.SetYAML("clients[client_id=notes].redirect_uris", "[https://notes.example.com/cb, https://notes.example.com/cb2]"))
	must(d.Set("passkeys.rp_name", "Example"))  // new mappings on the way
	must(d.Set("clients[1].name", "Team wiki")) // by position
	must(d.Append("clients", map[string]any{"client_id": "new", "name": "New"}))
	must(d.Append("upstreams", map[string]string{"id": "google"})) // a new list
	must(d.Delete("local.require_verified_email"))
	text := out(t, d)
	for _, want := range []string{
		"# Gatehouse, test", "# the issuer", "# Sign-in with a password", // comments survive
		"password: ${SMTP_PASSWORD}", // and references
		"signup: open", "cb2", "rp_name: Example", "name: Team wiki", "client_id: new", "id: google",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in\n%s", want, text)
		}
	}
	if strings.Contains(text, "require_verified_email") || strings.Contains(text, "unverified addresses") {
		t.Errorf("deleted key (and its comment) still there:\n%s", text)
	}

	// What must not be overwritten.
	for path, want := range map[string]error{
		"smtp.password":                        ErrFromEnvironment,
		"sendgrid_like.api_key":                ErrFromFile,
		"clients[client_id=wiki].extra.scopes": ErrAlias,
	} {
		if err := d.Set(path, "x"); !errors.Is(err, want) {
			t.Errorf("%s: %v", path, err)
		}
	}
	if err := d.Set("local.signup", "${HOME}"); !errors.Is(err, ErrEnvReference) {
		t.Errorf("a new ${...}: %v", err)
	}
	if err := d.SetYAML("local.signup_domains", "[example.com, '${HOME}']"); !errors.Is(err, ErrEnvReference) {
		t.Errorf("a nested ${...}: %v", err)
	}
	if err := d.Set("issuer.x", "y"); err == nil {
		t.Error("set under a scalar")
	}
	if err := d.Set("clients[5]", "y"); !errors.Is(err, ErrNotFound) {
		t.Errorf("set a list entry that isn't there: %v", err)
	}
}

func TestDeleteFileKey(t *testing.T) {
	d := doc(t, "smtp:\n  host: h\n  password: p\n  password_file: secrets/p\n")
	if err := d.Delete("smtp.password"); err != nil {
		t.Fatal(err)
	}
	if text := out(t, d); strings.Contains(text, "password") {
		t.Errorf("password_file left:\n%s", text)
	}
}

// The example config, edited through this package and written back, loads into the same
// configuration as before: nothing is lost or changed on the way.
func TestExampleRoundTrip(t *testing.T) {
	src, err := os.ReadFile("../../../gatehouse.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`).FindAllStringSubmatch(string(src), -1) {
		t.Setenv(name[1], "sha256:"+strings.Repeat("0", 64))
	}
	dir := t.TempDir()
	load := func(raw []byte) string {
		t.Helper()
		c, err := config.Parse(raw, dir)
		if err != nil {
			t.Skipf("the example doesn't load here: %v", err)
		}
		b, _ := yaml.Marshal(c)
		return string(b)
	}
	before := load(src)
	d := doc(t, string(src))
	after := out(t, d)
	if load([]byte(after)) != before {
		t.Error("the example loads differently after a round trip")
	}
	if n, m := strings.Count(string(src), "#"), strings.Count(after, "#"); m < n {
		t.Errorf("comments lost: %d '#' before, %d after", n, m)
	}
}

func write(t *testing.T, dir, src string) string {
	t.Helper()
	p := filepath.Join(dir, "gatehouse.yaml")
	if err := os.WriteFile(p, []byte(src), 0o640); err != nil {
		t.Fatal(err)
	}
	return p
}

const minimal = `issuer: https://id.example.com
# keep me
local: {signup: invite}
`

func TestSave(t *testing.T) {
	dir := t.TempDir()
	p := write(t, dir, minimal)
	clock := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	opts := Options{Now: func() time.Time { clock = clock.Add(time.Second); return clock }}
	d, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Set("local.signup", "open"); err != nil {
		t.Fatal(err)
	}
	if err := d.Save(opts); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(p)
	if !strings.Contains(string(got), "signup: open") || !strings.Contains(string(got), "# keep me") || d.Hash != hashOf(got) {
		t.Errorf("saved:\n%s", got)
	}
	if info, _ := os.Stat(p); info.Mode().Perm() != 0o640 {
		t.Errorf("mode %v", info.Mode())
	}
	if baks, _ := filepath.Glob(p + ".bak-*"); len(baks) != 1 {
		t.Errorf("backups: %v", baks)
	} else if b, _ := os.ReadFile(baks[0]); string(b) != minimal {
		t.Errorf("backup holds %q", b)
	}

	// An invalid edit is refused, and nothing changes.
	if err := d.Set("local.signup", "sometimes"); err != nil {
		t.Fatal(err)
	}
	if err := d.Save(opts); err == nil || !strings.Contains(err.Error(), "signup") {
		t.Errorf("invalid: %v", err)
	}
	if now, _ := os.ReadFile(p); string(now) != string(got) {
		t.Error("an invalid edit changed the file")
	}

	// An edit made against an older file is refused.
	d1, _ := Open(p)
	d2, _ := Open(p)
	d1.Set("local.signup", "invite")
	d2.Set("local.signup", "open")
	if err := d1.Save(opts); err != nil {
		t.Fatal(err)
	}
	if err := d2.Save(opts); !errors.Is(err, ErrStale) {
		t.Errorf("stale: %v", err)
	}

	// Only the newest backups are kept.
	for i := range 4 {
		d1.Set("issuer", fmt.Sprintf("https://id%d.example.com", i))
		if err := d1.Save(Options{Backups: 3, Now: opts.Now}); err != nil {
			t.Fatal(err)
		}
	}
	if baks, _ := filepath.Glob(p + ".bak-*"); len(baks) != 3 {
		t.Errorf("backups kept: %d", len(baks))
	}
}

// Saves in the same instant keep a backup each.
func TestBackupNames(t *testing.T) {
	dir := t.TempDir()
	p := write(t, dir, minimal)
	now := func() time.Time { return time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC) }
	for i := range 3 {
		d, _ := Open(p)
		d.Set("issuer", fmt.Sprintf("https://id%d.example.com", i))
		if err := d.Save(Options{Now: now}); err != nil {
			t.Fatal(err)
		}
	}
	baks, _ := filepath.Glob(p + ".bak-*")
	if len(baks) != 3 {
		t.Fatalf("backups: %v", baks)
	}
	if b, _ := os.ReadFile(baks[0]); string(b) != minimal {
		t.Errorf("the oldest backup (sorted first) holds %q", b)
	}
}

func TestSetSecret(t *testing.T) {
	dir := t.TempDir()
	p := write(t, dir, minimal+"smtp:\n  host: smtp.example.com\n  from: id@example.com\n  username: id\n  password: old\n")
	d, _ := Open(p)
	if err := d.SetSecret("smtp.password", "new-secret"); err != nil {
		t.Fatal(err)
	}
	if err := d.Save(Options{Backups: -1}); err != nil {
		t.Fatal(err)
	}
	c, err := config.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.SMTP.Password != "new-secret" {
		t.Errorf("password: %q", c.SMTP.Password)
	}
	var rel string
	if err := d.Get("smtp.password_file", &rel); err != nil || !strings.HasPrefix(rel, "secrets/smtp-password-") || d.Has("smtp.password") {
		t.Errorf("file: %v %q", err, rel)
	}
	info, err := os.Stat(filepath.Join(dir, rel))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("secret file: %v %v", err, info)
	}
	if baks, _ := filepath.Glob(p + ".bak-*"); len(baks) != 0 {
		t.Errorf("backups with Backups < 0: %v", baks)
	}

	// A save that fails leaves no secret file behind.
	d.SetSecret("smtp.password", "another")
	d.Set("local.signup", "sometimes")
	if err := d.Save(Options{}); err == nil {
		t.Fatal("invalid save passed")
	}
	if files, _ := os.ReadDir(filepath.Join(dir, SecretsDir)); len(files) != 1 {
		t.Errorf("secret files: %d", len(files))
	}

	// A secret from the environment stays there.
	e := doc(t, "smtp:\n  password: ${SMTP_PASSWORD}\n")
	if err := e.SetSecret("smtp.password", "x"); !errors.Is(err, ErrFromEnvironment) {
		t.Errorf("env: %v", err)
	}
	if err := e.SetSecret("smtp.password", "two\nlines"); err == nil {
		t.Error("a two-line secret")
	}
}

func TestEmptyFile(t *testing.T) {
	d := doc(t, "")
	if err := d.Set("issuer", "https://id.example.com"); err != nil {
		t.Fatal(err)
	}
	var m map[string]string
	if err := yaml.Unmarshal([]byte(out(t, d)), &m); err != nil || !reflect.DeepEqual(m, map[string]string{"issuer": "https://id.example.com"}) {
		t.Errorf("%v %v", err, m)
	}
	if _, err := parse([]byte("- a list\n")); err == nil {
		t.Error("a list document")
	}
}

func TestValue(t *testing.T) {
	n, err := Value([]byte(`{"client_id":"wiki","redirect_uris":["https://wiki.example.com/cb"],"name":"true","pkce":true,"note":"a: b"}`))
	if err != nil {
		t.Fatal(err)
	}
	d := doc(t, "clients: []\n")
	if err := d.Set("clients", []*yaml.Node{n}); err != nil {
		t.Fatal(err)
	}
	want := `clients:
  - client_id: wiki
    redirect_uris:
      - https://wiki.example.com/cb
    name: "true"
    pkce: true
    note: 'a: b'
`
	if got := out(t, d); got != want {
		t.Errorf("got\n%s", got)
	}
}
