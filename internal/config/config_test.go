package config

import (
	"path/filepath"
	"strings"
	"testing"
)

const base = `
issuer: https://auth.example.com
upstreams: [{id: google, issuer: "https://accounts.google.com", client_id: x, client_secret: y}]
`

func TestParseDefaults(t *testing.T) {
	c, err := Parse([]byte(base), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// No client host is trusted by default: CIMD stays off until allowed_hosts names one.
	if c.Tokens.AccessTTL.D().Minutes() != 10 || c.DCR.Enabled || *c.CIMD.Enabled || len(c.CIMD.AllowedHosts) != 0 ||
		len(c.CIMD.ConsentSkipHosts) != 0 || len(c.DCR.RedirectHosts) != 0 {
		t.Errorf("defaults: %+v %+v %+v", c.Tokens, c.CIMD, c.DCR)
	}
	c, err = Parse([]byte(base+"cimd: {allowed_hosts: [Apps.Example.com]}\n"), t.TempDir())
	if err != nil || !*c.CIMD.Enabled || c.CIMD.AllowedHosts[0] != "apps.example.com" {
		t.Errorf("cimd with hosts: %v %+v", err, c.CIMD)
	}
	if _, err := Parse([]byte(base+"cimd: {enabled: true}\n"), t.TempDir()); err == nil {
		t.Error("cimd.enabled without allowed_hosts was accepted")
	}
	if c.Signing.KeysDir == "" || c.Database == "" {
		t.Error("paths not defaulted")
	}
}

func TestParseRejects(t *testing.T) {
	cases := map[string]string{
		"http issuer":          "issuer: http://auth.example.com\nupstreams: [{id: g, issuer: \"https://a.example\", client_id: x, client_secret: y}]",
		"no sign-in method":    "issuer: https://auth.example.com\nlocal: {enabled: false}\npasskeys: {enabled: false}",
		"domains without smtp": base + "local: {signup: domains, signup_domains: [example.com]}\n",
		"reserved upstream":    "issuer: https://auth.example.com\nupstreams: [{id: local, issuer: \"https://a.example\", client_id: x, client_secret: y}]",
		"unknown field":        base + "bogus: 1\n",
		"unset env var":        base + "admin: {token_hash: ${GATEHOUSE_TEST_UNSET_VAR}}\n",
		"http resource":        base + "resources: [{url: \"http://api.example.com\", access: {any_user: true}}]\n",
		"resource no access":   base + "resources: [{url: \"https://api.example.com\"}]\n",
		"client no access":     base + "clients: [{client_id: a, redirect_uris: [\"https://a.example.com/cb\"]}]\n",
		"client http redirect": base + "clients: [{client_id: a, redirect_uris: [\"http://a.example.com/cb\"], access: {any_user: true}}]\n",
		"client url id":        base + "clients: [{client_id: \"https://a.example.com/m\", redirect_uris: [\"https://a.example.com/cb\"], access: {any_user: true}}]\n",
		"unknown resource":     base + "clients: [{client_id: a, redirect_uris: [\"https://a.example.com/cb\"], resources: [\"https://x.example.com\"], access: {any_user: true}}]\n",
	}
	for name, raw := range cases {
		if _, err := Parse([]byte(raw), t.TempDir()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestEnvExpansion(t *testing.T) {
	t.Setenv("GH_TEST_SECRET", "s3cret")
	c, err := Parse([]byte(strings.Replace(base, "client_secret: y", "client_secret: ${GH_TEST_SECRET}", 1)), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if c.Upstreams[0].ClientSecret != "s3cret" {
		t.Error("env not expanded")
	}
}

func TestAccess(t *testing.T) {
	a := &Access{Domains: []string{"Example.com"}, Emails: []string{"bob@other.com"}, Subjects: []string{"google:u1"}}
	if err := a.normalize(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"1098765432101234567890", "u1"} {
		if err := (&Access{Subjects: []string{bad}}).normalize(); err == nil {
			t.Errorf("bare subject %q accepted", bad)
		}
	}
	if err := (&Access{Subjects: []string{"AbCdEfGhIjKlMnOpQrStUv"}}).normalize(); err != nil {
		t.Errorf("user ID refused: %v", err)
	}
	cases := []struct {
		id, email string
		verified  bool
		want      bool
	}{
		{"x", "alice@example.com", true, true},
		{"x", "alice@EXAMPLE.com", true, true},
		{"x", "alice@example.com", false, false},
		{"x", "alice@sub.example.com", true, false},
		{"x", "alice@example.com.evil", true, false},
		{"x", "bob@other.com", true, true},
		{"google:u1", "", false, true},
		{"github:u1", "", false, false},
		{"x", "", false, false},
	}
	for _, c := range cases {
		if got := a.Allows([]string{c.id}, c.email, c.verified); got != c.want {
			t.Errorf("%+v: got %v", c, got)
		}
	}
}

func TestValidateRedirectURI(t *testing.T) {
	for _, ok := range []string{"https://a.example.com/cb", "http://127.0.0.1/cb", "http://localhost:3000/cb", "com.example.app:/cb"} {
		if err := ValidateRedirectURI(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"http://a.example.com/cb", "https://a.example.com/cb#x", "javascript:alert(1)", "data:text/html,x", "", "https://*.example.com/cb"} {
		if err := ValidateRedirectURI(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

// database is a SQLite file relative to the config file, or a PostgreSQL URL kept as it is.
func TestDatabaseSetting(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct{ value, want, kind string }{
		{"", filepath.Join(dir, "data", "gatehouse.db"), "sqlite"},
		{"db/gh.db", filepath.Join(dir, "db", "gh.db"), "sqlite"},
		{"/var/lib/gh.db", "/var/lib/gh.db", "sqlite"},
		{"postgres://gh:pw@db.internal/gatehouse?sslmode=verify-full", "postgres://gh:pw@db.internal/gatehouse?sslmode=verify-full", "postgres"},
		{"postgresql://db.internal/gatehouse?sslmode=disable", "postgresql://db.internal/gatehouse?sslmode=disable", "postgres"},
		{"postgres://gh:pw@127.0.0.1:5432/gatehouse", "postgres://gh:pw@127.0.0.1:5432/gatehouse", "postgres"},
		{"postgres://gh@localhost/gatehouse", "postgres://gh@localhost/gatehouse", "postgres"},
		{"postgres:///gatehouse?host=/run/postgresql", "postgres:///gatehouse?host=/run/postgresql", "postgres"},
	} {
		y := base
		if tc.value != "" {
			y += "database: " + tc.value + "\n"
		}
		c, err := Parse([]byte(y), dir)
		if err != nil || c.Database != tc.want || c.DatabaseKind() != tc.kind {
			t.Errorf("%q: %v %q %s", tc.value, err, c.Database, c.DatabaseKind())
		}
	}
	for _, bad := range []string{
		"mysql://u:hunter2@h/db",
		// No sslmode for a server on another host: the driver would fall back to plain text.
		"postgres://u:hunter2@db.internal/gatehouse",
		// A password with an unencoded character.
		"postgres://u:hun#ter2@db.internal/gatehouse?sslmode=verify-full",
		// Keyword settings would become a SQLite file named after them.
		"'host=db.internal user=u password=hunter2 dbname=gatehouse'",
	} {
		_, err := Parse([]byte(base+"database: "+bad+"\n"), dir)
		if err == nil || strings.Contains(err.Error(), "hunter2") || strings.Contains(err.Error(), "ter2") {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

func TestIssuerCharacters(t *testing.T) {
	dir := t.TempDir()
	rest := strings.Replace(base, "issuer: https://auth.example.com\n", "", 1)
	for _, ok := range []string{
		"https://id.example.com", "https://xn--bcher-kva.example/auth", "http://localhost:8080",
		"https://id.example.com/a_b~c/v1", "https://id.example.com:8443",
	} {
		if _, err := Parse([]byte("issuer: "+ok+"\n"+rest), dir); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"https://bücher.example", "https://id.example.com/o'brien", "https://id.example.com/(x)"} {
		if _, err := Parse([]byte("issuer: \""+bad+"\"\n"+rest), dir); err == nil || !strings.Contains(err.Error(), "punycode") {
			t.Errorf("%s: %v", bad, err)
		}
	}
}
