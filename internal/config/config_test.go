package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
		if got := a.Allows(&Subject{IDs: []string{c.id}, Email: c.email, EmailVerified: c.verified}); got != c.want {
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

func TestClientAuthConfig(t *testing.T) {
	const res = "resources: [{url: \"https://api.example.com\", scopes: [api:read], access: {any_user: true}}]\n"
	const jwk = `{"keys":[{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0","kid":"k1"}]}`
	ok := map[string]string{
		"client credentials, secret": res + "clients: [{client_id: w, secret_hash: \"" + HashSecret("s") + "\", grant_types: [client_credentials], resources: [\"https://api.example.com\"]}]\n",
		"private_key_jwt inline":     res + "clients: [{client_id: w, jwks: " + jwk + ", grant_types: [client_credentials], resources: [\"https://api.example.com\"]}]\n",
		"private_key_jwt uri":        "clients: [{client_id: w, jwks_uri: \"https://keys.example.com/jwks\", redirect_uris: [\"https://a.example.com/cb\"], access: {any_user: true}}]\n",
		"introspection":              "resources: [{url: \"https://api.example.com\", access: {any_user: true}, introspection: {client_id: api, secret_hash: \"" + HashSecret("s") + "\"}}]\n",
		"mtls":                       "trusted_proxies: [127.0.0.1]\nmtls: {client_cert_header: X-Client-Cert}\nclients: [{client_id: w, token_endpoint_auth_method: self_signed_tls_client_auth, jwks: " + jwk + ", tls_client_certificate_bound_access_tokens: true, redirect_uris: [\"https://a.example.com/cb\"], access: {any_user: true}}]\n",
	}
	for name, raw := range ok {
		c, err := Parse([]byte(base+raw), t.TempDir())
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if name == "private_key_jwt inline" && (c.Client("w").AuthMethods()[0] != AuthPrivateKeyJWT || c.Client("w").Public() || c.Client("w").KeySet() == nil) {
			t.Errorf("%s: %v", name, c.Client("w").AuthMethods())
		}
		if name == "introspection" && (c.IntrospectingResource("api") == nil || !c.IntrospectingResource("api").Introspection.Check("s")) {
			t.Errorf("%s: credentials not found", name)
		}
	}
	// Existing clients keep both secret methods.
	c, _ := Parse([]byte(base+"clients: [{client_id: a, secret_hash: \""+HashSecret("s")+"\", redirect_uris: [\"https://a.example.com/cb\"], access: {any_user: true}}]\n"), t.TempDir())
	if m := c.Client("a").AuthMethods(); len(m) != 2 || !c.Client("a").AllowsGrant(GrantRefresh) || c.Client("a").AllowsGrant(GrantClientCreds) {
		t.Errorf("secret client: %v %v", m, c.Client("a").GrantTypes)
	}

	bad := map[string]string{
		"client_secret_jwt":       "clients: [{client_id: w, token_endpoint_auth_method: client_secret_jwt, secret_hash: \"" + HashSecret("s") + "\", redirect_uris: [\"https://a.example.com/cb\"], access: {any_user: true}}]\n",
		"cc public":               res + "clients: [{client_id: w, grant_types: [client_credentials], resources: [\"https://api.example.com\"]}]\n",
		"cc without resources":    "clients: [{client_id: w, secret_hash: \"" + HashSecret("s") + "\", grant_types: [client_credentials]}]\n",
		"unknown grant":           "clients: [{client_id: w, grant_types: [password], redirect_uris: [\"https://a.example.com/cb\"], access: {any_user: true}}]\n",
		"refresh alone":           res + "clients: [{client_id: w, secret_hash: \"" + HashSecret("s") + "\", grant_types: [refresh_token, client_credentials], resources: [\"https://api.example.com\"]}]\n",
		"cc with redirect":        res + "clients: [{client_id: w, secret_hash: \"" + HashSecret("s") + "\", grant_types: [client_credentials], resources: [\"https://api.example.com\"], redirect_uris: [\"https://a.example.com/cb\"]}]\n",
		"jwks and secret":         "clients: [{client_id: w, jwks: " + jwk + ", secret_hash: \"" + HashSecret("s") + "\", redirect_uris: [\"https://a.example.com/cb\"], access: {any_user: true}}]\n",
		"jwks and jwks_uri":       "clients: [{client_id: w, jwks: " + jwk + ", jwks_uri: \"https://k.example.com/j\", redirect_uris: [\"https://a.example.com/cb\"], access: {any_user: true}}]\n",
		"http jwks_uri":           "clients: [{client_id: w, jwks_uri: \"http://k.example.com/j\", redirect_uris: [\"https://a.example.com/cb\"], access: {any_user: true}}]\n",
		"private key in jwks":     "clients: [{client_id: w, jwks: {keys: [{kty: EC, crv: P-256, x: f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU, y: x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0, d: jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI}]}, redirect_uris: [\"https://a.example.com/cb\"], access: {any_user: true}}]\n",
		"symmetric jwks":          "clients: [{client_id: w, jwks: {keys: [{kty: oct, k: AAAA}]}, redirect_uris: [\"https://a.example.com/cb\"], access: {any_user: true}}]\n",
		"tls without mtls":        "clients: [{client_id: w, tls_client_auth_subject_dn: CN=w, redirect_uris: [\"https://a.example.com/cb\"], access: {any_user: true}}]\n",
		"tls without ca_file":     "trusted_proxies: [127.0.0.1]\nmtls: {client_cert_header: X-Client-Cert}\nclients: [{client_id: w, tls_client_auth_subject_dn: CN=w, redirect_uris: [\"https://a.example.com/cb\"], access: {any_user: true}}]\n",
		"mtls without proxies":    "mtls: {client_cert_header: X-Client-Cert}\n",
		"bound public":            "trusted_proxies: [127.0.0.1]\nmtls: {client_cert_header: X-Client-Cert}\nclients: [{client_id: w, tls_client_certificate_bound_access_tokens: true, redirect_uris: [\"https://a.example.com/cb\"], access: {any_user: true}}]\n",
		"introspection no secret": "resources: [{url: \"https://api.example.com\", access: {any_user: true}, introspection: {client_id: api}}]\n",
		"introspection client id": "resources: [{url: \"https://api.example.com\", access: {any_user: true}, introspection: {client_id: a, secret_hash: \"" + HashSecret("s") + "\"}}]\nclients: [{client_id: a, redirect_uris: [\"https://a.example.com/cb\"], access: {any_user: true}}]\n",
	}
	for name, raw := range bad {
		if _, err := Parse([]byte(base+raw), t.TempDir()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// mtls is a setting of the whole server.
	realms := base + "trusted_proxies: [127.0.0.1]\nrealms:\n  - id: a\n    issuer: https://a.example.com\n    mtls: {client_cert_header: X}\n"
	if _, err := Parse([]byte(realms), t.TempDir()); err == nil {
		t.Error("mtls in a realm was accepted")
	}
}

// pkce: optional is for confidential clients with the authorization code grant only.
func TestClientPKCE(t *testing.T) {
	const res = "resources: [{url: \"https://api.example.com\", scopes: [api:read], access: {any_user: true}}]\n"
	const jwk = `{"keys":[{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0","kid":"k1"}]}`
	web := `redirect_uris: ["https://a.example.com/cb"], access: {any_user: true}`
	ok := map[string]struct {
		raw      string
		optional bool
	}{
		"left out":           {"clients: [{client_id: w, " + web + "}]\n", false},
		"required, public":   {"clients: [{client_id: w, pkce: required, " + web + "}]\n", false},
		"optional, secret":   {"clients: [{client_id: w, pkce: optional, secret_hash: \"" + HashSecret("s") + "\", " + web + "}]\n", true},
		"optional, post":     {"clients: [{client_id: w, pkce: optional, token_endpoint_auth_method: client_secret_post, secret_hash: \"" + HashSecret("s") + "\", " + web + "}]\n", true},
		"optional, key auth": {"clients: [{client_id: w, pkce: optional, jwks: " + jwk + ", " + web + "}]\n", true},
	}
	for name, c := range ok {
		cfg, err := Parse([]byte(base+c.raw), t.TempDir())
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got := cfg.Client("w").AllowsNoPKCE(); got != c.optional {
			t.Errorf("%s: AllowsNoPKCE() = %v", name, got)
		}
	}
	bad := map[string]string{
		"optional, public":    "clients: [{client_id: w, pkce: optional, " + web + "}]\n",
		"optional, auth none": "clients: [{client_id: w, pkce: optional, token_endpoint_auth_method: none, " + web + "}]\n",
		"optional, no code":   res + "clients: [{client_id: w, pkce: optional, secret_hash: \"" + HashSecret("s") + "\", grant_types: [client_credentials], resources: [\"https://api.example.com\"]}]\n",
		"not a value":         "clients: [{client_id: w, pkce: plain, secret_hash: \"" + HashSecret("s") + "\", " + web + "}]\n",
		"off is not a value":  "clients: [{client_id: w, pkce: \"off\", secret_hash: \"" + HashSecret("s") + "\", " + web + "}]\n",
	}
	for name, raw := range bad {
		if _, err := Parse([]byte(base+raw), t.TempDir()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The problem is placed at the field, for check-config and the console.
	raw := []byte(base + "clients: [{client_id: w, pkce: optional, " + web + "}]\n")
	_, err := Parse(raw, t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "client w: pkce: optional is for confidential clients only") {
		t.Fatalf("public client: %v", err)
	}
	probs := ExplainError(raw, err)
	if len(probs) != 1 || probs[0].Field != "clients.[].pkce" || len(probs[0].Path) != 3 || probs[0].Path[2].Key != "pkce" || probs[0].Code != ProblemInvalid {
		t.Errorf("public client: problems %+v", probs)
	}
	raw = []byte(base + "clients: [{client_id: w, pkce: plain, secret_hash: \"" + HashSecret("s") + "\", " + web + "}]\n")
	_, err = Parse(raw, t.TempDir())
	if probs := ExplainError(raw, err); len(probs) != 1 || probs[0].Field != "clients.[].pkce" || probs[0].Code != ProblemNotOption {
		t.Errorf("not a value: problems %+v", probs)
	}
}

func TestRedis(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "redis-pw"), []byte("s3cret\n"), 0o600)
	c, err := Parse([]byte(base+"redis: {url: \"rediss://redis.internal:6380/2\", password_file: redis-pw}\n"), dir)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Redis.Enabled() || c.Redis.Password != "s3cret" || c.Redis.KeyPrefix != "gatehouse:" {
		t.Fatalf("redis: %+v", c.Redis)
	}
	if c, _ := Parse([]byte(base), dir); c.Redis.Enabled() {
		t.Fatal("redis on by default")
	}
	for name, y := range map[string]string{
		"not a redis url":      `redis: {url: "http://redis.internal"}`,
		"no host":              `redis: {url: "redis://"}`,
		"bad database":         `redis: {url: "redis://redis.internal/x"}`,
		"two passwords":        `redis: {url: "redis://:a@redis.internal", password: b}`,
		"password without url": `redis: {password: b}`,
		"fragment":             `redis: {url: "redis://:a#b@redis.internal"}`,
	} {
		_, err := Parse([]byte(base+y+"\n"), dir)
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "redis.internal") || strings.Contains(err.Error(), ":a") {
			t.Errorf("%s: the error shows the url: %v", name, err)
		}
	}
}

func TestExchangeAndDeviceConfig(t *testing.T) {
	const res = "resources: [{url: \"https://api.example.com\", scopes: [api:read], access: {any_user: true}}, {url: \"https://b.example.com\", access: {any_user: true}}]\n"
	web := "{client_id: web, redirect_uris: [\"https://a.example.com/cb\"], access: {any_user: true}}"
	sec := "secret_hash: \"" + HashSecret("s") + "\""
	te := "grant_types: [\"" + GrantTokenExchange + "\"]"
	dc := "grant_types: [\"" + GrantDeviceCode + "\", refresh_token]"
	ok := map[string]string{
		"exchange":           res + "clients: [" + web + ", {client_id: gw, " + sec + ", " + te + ", token_exchange: {from_clients: [web], resources: [\"https://api.example.com/\"]}}]\n",
		"device":             "clients: [{client_id: tv, " + dc + ", access: {any_user: true}}]\n",
		"device first_party": "clients: [{client_id: tv, " + dc + ", access: {any_user: true}, first_party: true}]\n",
	}
	for name, raw := range ok {
		c, err := Parse([]byte(base+raw), t.TempDir())
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if name == "exchange" && c.Client("gw").TokenExchange.Resources[0] != "https://api.example.com" {
			t.Errorf("resources not canonical: %v", c.Client("gw").TokenExchange.Resources)
		}
	}
	bad := map[string]string{
		"exchange without policy":    res + "clients: [" + web + ", {client_id: gw, " + sec + ", " + te + "}]\n",
		"policy without grant":       res + "clients: [" + web + ", {client_id: gw, " + sec + ", grant_types: [client_credentials], resources: [\"https://api.example.com\"], token_exchange: {from_clients: [web], resources: [\"https://api.example.com\"]}}]\n",
		"public exchanger":           res + "clients: [" + web + ", {client_id: gw, " + te + ", token_exchange: {from_clients: [web], resources: [\"https://api.example.com\"]}}]\n",
		"unknown from_client":        res + "clients: [" + web + ", {client_id: gw, " + sec + ", " + te + ", token_exchange: {from_clients: [nobody], resources: [\"https://api.example.com\"]}}]\n",
		"no from_clients":            res + "clients: [" + web + ", {client_id: gw, " + sec + ", " + te + ", token_exchange: {resources: [\"https://api.example.com\"]}}]\n",
		"no resources":               res + "clients: [" + web + ", {client_id: gw, " + sec + ", " + te + ", token_exchange: {from_clients: [web]}}]\n",
		"unknown resource":           res + "clients: [" + web + ", {client_id: gw, " + sec + ", " + te + ", token_exchange: {from_clients: [web], resources: [\"https://c.example.com\"]}}]\n",
		"outside client resources":   res + "clients: [" + web + ", {client_id: gw, " + sec + ", " + te + ", resources: [\"https://b.example.com\"], token_exchange: {from_clients: [web], resources: [\"https://api.example.com\"]}}]\n",
		"device without access":      "clients: [{client_id: tv, " + dc + "}]\n",
		"device with redirect":       "clients: [{client_id: tv, " + dc + ", access: {any_user: true}, redirect_uris: [\"https://a.example.com/cb\"]}]\n",
		"service first_party":        res + "clients: [{client_id: svc, " + sec + ", grant_types: [client_credentials], resources: [\"https://api.example.com\"], first_party: true}]\n",
		"refresh with only exchange": res + "clients: [" + web + ", {client_id: gw, " + sec + ", grant_types: [refresh_token, \"" + GrantTokenExchange + "\"], token_exchange: {from_clients: [web], resources: [\"https://api.example.com\"]}}]\n",
	}
	for name, raw := range bad {
		if _, err := Parse([]byte(base+raw), t.TempDir()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestAuthorizationHardeningConfig(t *testing.T) {
	jwks := `{keys: [{kty: EC, crv: P-256, x: "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU", y: "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}]}`
	ok := map[string]string{
		"par":      "par: {required: true, request_uri_ttl: 2m}\nclients: [{client_id: a, redirect_uris: [\"https://a.example.com/cb\"], access: {any_user: true}, require_pushed_authorization_requests: true}]\n",
		"jar":      "clients: [{client_id: a, redirect_uris: [\"https://a.example.com/cb\"], access: {any_user: true}, jwks: " + jwks + ", require_signed_request_object: true}]\n",
		"dpop":     "dpop: {require_nonce: true, nonce_ttl: 1m, proof_max_age: 2m}\nclients: [{client_id: a, redirect_uris: [\"https://a.example.com/cb\"], access: {any_user: true}, dpop_bound_access_tokens: true}]\n",
		"defaults": "",
	}
	for name, raw := range ok {
		c, err := Parse([]byte(base+raw), t.TempDir())
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if name == "defaults" && (c.PAR.RequestURITTL.D() != time.Minute || c.DPoP.ProofMaxAge.D() != 5*time.Minute || c.PAR.Required || c.DPoP.RequireNonce) {
			t.Errorf("defaults: %+v %+v", c.PAR, c.DPoP)
		}
	}
	bad := map[string]string{
		"signed without keys": "clients: [{client_id: a, redirect_uris: [\"https://a.example.com/cb\"], access: {any_user: true}, require_signed_request_object: true}]\n",
		"PAR without code":    "clients: [{client_id: a, grant_types: [\"" + GrantDeviceCode + "\"], access: {any_user: true}, require_pushed_authorization_requests: true}]\n",
		"long ttl":            "par: {request_uri_ttl: 1h}\n",
		"short ttl":           "par: {request_uri_ttl: 1s}\n",
		"long proof age":      "dpop: {proof_max_age: 2h}\n",
		"short nonce ttl":     "dpop: {nonce_ttl: 1s}\n",
	}
	for name, raw := range bad {
		if _, err := Parse([]byte(base+raw), t.TempDir()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
