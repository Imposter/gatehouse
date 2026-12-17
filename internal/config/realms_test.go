package config

import (
	"path/filepath"
	"strings"
	"testing"
)

const realmsBase = `
data_dir: /var/lib/gatehouse
tokens: {access_ttl: 5m}
smtp: {host: smtp.example.com, from: id@example.com}
upstreams: [{id: google, issuer: "https://accounts.google.com", client_id: x, client_secret: y}]
admin: {token_hash: "` + "sha256:0000000000000000000000000000000000000000000000000000000000000000" + `"}
realms:
  - id: default
    issuer: https://id.example.com
    clients: [{client_id: web, redirect_uris: ["https://app.example.com/cb"], access: {any_user: true}}]
    roles: {admin: {emails: [a@example.com]}}
  - id: acme
    issuer: https://id.example.com/realms/acme
    tokens: {id_token_ttl: 1m}
    local: {signup: open}
    upstreams: []
    clients: [{client_id: web, redirect_uris: ["https://acme.example.com/cb"], access: {domains: [acme.example]}}]
`

func TestRealms(t *testing.T) {
	c, err := Parse([]byte(realmsBase), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	realms := c.Realms()
	if len(realms) != 2 || c.RealmID() != "default" || !c.HasRealmsList() {
		t.Fatalf("realms: %d, first %q", len(realms), c.RealmID())
	}
	def, acme := c.Realm("default"), c.Realm("acme")
	if def == nil || acme == nil || c.Realm("nope") != nil {
		t.Fatal("Realm lookup")
	}
	if acme.Issuer != "https://id.example.com/realms/acme" || acme.IssuerPath() != "/realms/acme" {
		t.Errorf("acme issuer %s %s", acme.Issuer, acme.IssuerPath())
	}
	// Inherited, merged key by key, and replaced.
	if acme.Tokens.AccessTTL.D().Minutes() != 5 || acme.Tokens.IDTokenTTL.D().Minutes() != 1 || def.Tokens.IDTokenTTL.D().Minutes() != 10 {
		t.Errorf("tokens: default %+v, acme %+v", def.Tokens, acme.Tokens)
	}
	if !acme.SMTP.Enabled() || len(def.Upstreams) != 1 || len(acme.Upstreams) != 0 {
		t.Errorf("smtp or upstreams not inherited as expected")
	}
	if acme.Local.Signup != "open" || def.Local.Signup != "invite" {
		t.Errorf("local.signup: %s %s", def.Local.Signup, acme.Local.Signup)
	}
	// Each realm's own clients and roles: the same client ID in each.
	if def.Client("web").RedirectURIs[0] != "https://app.example.com/cb" || acme.Client("web").RedirectURIs[0] != "https://acme.example.com/cb" {
		t.Errorf("clients are not per realm")
	}
	if len(acme.Roles) != 0 || len(def.Roles) != 1 {
		t.Errorf("roles leaked between realms")
	}
	// Server-wide settings are the same for every realm.
	if def.Database != acme.Database || def.SecretKeyFile != acme.SecretKeyFile || def.Listen != acme.Listen {
		t.Errorf("server settings differ between realms")
	}
	// Keys: the default realm where it always was, the others apart.
	if def.Signing.KeysDir != filepath.Join("/var/lib/gatehouse", "keys") || acme.Signing.KeysDir != filepath.Join("/var/lib/gatehouse", "realms", "acme", "keys") {
		t.Errorf("keys dirs %s %s", def.Signing.KeysDir, acme.Signing.KeysDir)
	}
	// Passkeys default to each realm's issuer host.
	if acme.Passkeys.RPID != "id.example.com" {
		t.Errorf("rp_id %s", acme.Passkeys.RPID)
	}
	// The top-level admin token works in every realm, without being a realm's own.
	if !acme.AdminEnabled() || acme.Admin.Enabled() {
		t.Errorf("server-wide admin: enabled %v, realm's own %v", acme.AdminEnabled(), acme.Admin.Enabled())
	}
}

// A configuration without realms is the default realm, as before.
func TestNoRealmsIsDefault(t *testing.T) {
	c, err := Parse([]byte(base+"admin: {token_hash: \"sha256:0000000000000000000000000000000000000000000000000000000000000000\"}\n"), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if c.RealmID() != DefaultRealm || len(c.Realms()) != 1 || c.Realms()[0] != c || c.HasRealmsList() {
		t.Errorf("realm %q, %d realms", c.RealmID(), len(c.Realms()))
	}
	if !c.AdminEnabled() || !strings.HasSuffix(c.Signing.KeysDir, "keys") {
		t.Errorf("admin %v keys %s", c.AdminEnabled(), c.Signing.KeysDir)
	}
}

func TestRealmsReject(t *testing.T) {
	head := "upstreams: [{id: google, issuer: \"https://accounts.google.com\", client_id: x, client_secret: y}]\n"
	one := "  - id: a\n    issuer: https://id.example.com\n"
	cases := map[string]string{
		"empty list":             head + "realms: []\n",
		"not a list":             head + "realms: {a: 1}\n",
		"no id":                  head + "realms:\n  - issuer: https://id.example.com\n",
		"bad id":                 head + "realms:\n  - id: Bad.Id\n    issuer: https://id.example.com\n",
		"duplicate id":           head + "realms:\n" + one + "  - id: a\n    issuer: https://other.example.com\n",
		"duplicate issuer":       head + "realms:\n" + one + "  - id: b\n    issuer: https://id.example.com/\n",
		"issuer at top":          head + "issuer: https://id.example.com\nrealms:\n" + one,
		"clients at top":         head + "clients: []\nrealms:\n" + one,
		"roles at top":           head + "roles: {}\nrealms:\n" + one,
		"keys_dir at top":        head + "signing: {keys_dir: /k}\nrealms:\n" + one,
		"previous_keys at top":   head + "signing: {previous_keys: [/k]}\nrealms:\n" + one,
		"listen in realm":        head + "realms:\n" + one + "    listen: \":9090\"\n",
		"database in realm":      head + "realms:\n" + one + "    database: /x.db\n",
		"ui.dir in realm":        head + "realms:\n" + one + "    ui: {dir: /x}\n",
		"unknown field in realm": head + "realms:\n" + one + "    bogus: 1\n",
		"unknown field at top":   head + "bogus: 1\nrealms:\n" + one,
		"unknown nested field":   head + "realms:\n" + one + "    tokens: {acess_ttl: 1m}\n",
		"shared keys dir":        head + "realms:\n" + one + "    signing: {keys_dir: /k}\n  - id: b\n    issuer: https://b.example.com\n    signing: {keys_dir: /k}\n",
		"route under another":    head + "realms:\n" + one + "  - id: b\n    issuer: https://id.example.com/token\n",
		"only the port differs":  head + "realms:\n" + one + "  - id: b\n    issuer: https://id.example.com:8443\n",
		"key twice in a realm":   head + "local: {signup: invite}\nrealms:\n" + one + "    local: {signup: invite}\n    local: {signup: open}\n",
		"nested key twice":       head + "realms:\n" + one + "    local: {signup: invite, signup: open}\n",
		"key twice at top":       head + "tokens: {access_ttl: 1m}\ntokens: {access_ttl: 2m}\nrealms:\n" + one,
		"realm fails alone":      head + "realms:\n  - id: a\n    issuer: http://id.example.com\n",
	}
	for name, raw := range cases {
		if _, err := Parse([]byte(raw), t.TempDir()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The line of a mistake in a realm is the line in the file.
	_, err := Parse([]byte(head+"realms:\n"+one+"    bogus: 1\n"), t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "line 5") {
		t.Errorf("unknown field message: %v", err)
	}
	// Realms on their own hosts, or side by side under one, are fine.
	ok := head + "realms:\n" + one + "  - id: b\n    issuer: https://b.example.com\n  - id: c\n    issuer: https://id.example.com/realms/c\n"
	if _, err := Parse([]byte(ok), t.TempDir()); err != nil {
		t.Errorf("valid realms refused: %v", err)
	}
}

// redis is the server's: every realm has it, and a realm can't set its own.
func TestRealmsRedis(t *testing.T) {
	c, err := Parse([]byte("redis: {url: \"redis://redis.internal:6379/0\"}\n"+realmsBase), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range c.Realms() {
		if !r.Redis.Enabled() || r.Redis.KeyPrefix != "gatehouse:" {
			t.Errorf("realm %s: redis %+v", r.RealmID(), r.Redis)
		}
	}
	inRealm := strings.Replace(realmsBase, "    local: {signup: open}\n", "    local: {signup: open}\n    redis: {url: \"redis://other:6379\"}\n", 1)
	if _, err := Parse([]byte(inRealm), t.TempDir()); err == nil {
		t.Error("redis in a realm accepted")
	}
}
