package main

import (
	"context"
	"encoding/base64"
	"flag"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/metrics"
	"github.com/Imposter/gatehouse/internal/store"
	"github.com/Imposter/gatehouse/internal/telemetry"
)

func TestParseArgs(t *testing.T) {
	for _, c := range []struct {
		args  []string
		event string
		json  bool
		pos   []string
		err   string
	}{
		{args: []string{"a", "b"}, pos: []string{"a", "b"}},
		{args: []string{"--event", "x", "a"}, event: "x", pos: []string{"a"}},
		{args: []string{"a", "--event", "x", "b"}, event: "x", pos: []string{"a", "b"}},
		{args: []string{"a", "b", "--json"}, json: true, pos: []string{"a", "b"}},
		{args: []string{"a", "--event=x", "--json", "b"}, event: "x", json: true, pos: []string{"a", "b"}},
		{args: []string{"a", "--", "--json", "-b"}, pos: []string{"a", "--json", "-b"}},
		{args: []string{"--", "a"}, pos: []string{"a"}},
		{args: []string{"a", "--confg", "x"}, err: "not defined"},
		{args: []string{"a", "-"}, pos: []string{"a", "-"}},
		{args: []string{"-AbCdEfGhIjKlMnOpQrStU", "--json"}, json: true, pos: []string{"-AbCdEfGhIjKlMnOpQrStU"}}, // an ID
		{args: []string{"--event", "x", "--AbCdEfGhIjKlMnOpQrSt"}, event: "x", pos: []string{"--AbCdEfGhIjKlMnOpQrSt"}},
		{args: []string{"--event", "-AbCdEfGhIjKlMnOpQrStU"}, event: "-AbCdEfGhIjKlMnOpQrStU", pos: []string{}}, // a flag's value
		{args: []string{"-json", "a"}, json: true, pos: []string{"a"}},
		{args: []string{"a", "-AbC"}, err: "after \"--\""}, // not an ID, so a misspelled flag
		{args: []string{"a", "--event"}, err: "needs an argument"},
		{args: nil, pos: []string{}},
	} {
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		fs.SetOutput(new(strings.Builder))
		event := fs.String("event", "", "")
		asJSON := fs.Bool("json", false, "")
		err := parseArgs(fs, c.args)
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%q: err %v, want %q", c.args, err, c.err)
			}
			continue
		}
		if err != nil || *event != c.event || *asJSON != c.json || !slices.Equal(fs.Args(), c.pos) {
			t.Errorf("%q: event %q json %v args %q err %v", c.args, *event, *asJSON, fs.Args(), err)
		}
	}
}

func TestConfigFirst(t *testing.T) {
	for _, c := range []struct{ in, out string }{
		{"users list", "users list"},
		{"--config f users list", "users --config f list"},
		{"-config=f users list", "users -config=f list"},
		{"--config f", "serve --config f"},
		{"--config f --config g audit", "audit --config f --config g"},
		{"--event x audit", "--event x audit"}, // only --config moves
	} {
		if got := strings.Join(configFirst(strings.Fields(c.in)), " "); got != c.out {
			t.Errorf("%q: got %q, want %q", c.in, got, c.out)
		}
	}
}

// The orders from the bug report, run for real against a throwaway SQLite database. The
// config is never in the working directory, so only a --config that was applied finds it.
func TestConfigFlagAnywhere(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "gh.yaml")
	data := filepath.Join(dir, "data")
	os.WriteFile(cfgPath, []byte("issuer: http://localhost:8080\nlisten: 127.0.0.1:8080\ndata_dir: "+data+"\nlocal: {signup: invite}\n"), 0o600)
	t.Setenv("GATEHOUSE_CONFIG", filepath.Join(dir, "missing.yaml"))
	t.Chdir(t.TempDir())

	quiet(t)
	if err := run([]string{"users", "invite", "demo@example.com", "Demo", "User", "--config", cfgPath}); err != nil {
		t.Fatalf("invite with --config last: %v", err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(cfg.Database)
	if err != nil {
		t.Fatal(err)
	}
	list, err := st.Users(context.Background(), "demo@example.com")
	st.Close()
	if err != nil || len(list) != 1 {
		t.Fatalf("users: %v %v", list, err)
	}
	if list[0].Name != "Demo User" {
		t.Fatalf("name saved as %q", list[0].Name)
	}
	// Run the commands below on a user whose ID starts with "-", as IDs made by older
	// versions could, so the hard case is checked every run rather than by chance.
	id := "-OlderIdStartingWithAD"
	addUser(t, cfgPath, "old@example.com", id)

	for _, args := range [][]string{
		{"users", "reset-link", id, "--config", cfgPath},
		{"--config", cfgPath, "users", "reset-link", id},
		{"users", "--config", cfgPath, "reset-link", id},
		{"users", "reset-link", "--config=" + cfgPath, id},
		{"users", "unlock", id, "--config", cfgPath},
		{"audit", "--limit", "5", "--config", cfgPath},
		{"--config", cfgPath, "check-config"},
		{"check-config", "--config", cfgPath},
	} {
		if err := run(args); err != nil {
			t.Errorf("%q: %v", args, err)
		}
	}

	for _, args := range [][]string{
		{"users", "invite", "x@example.com", "X", "--confg", cfgPath}, // misspelled flag
		{"users", "reset-link", id, "extra", "--config", cfgPath},     // too many arguments
		{"users", "unlock", "no-such-user", "--config", cfgPath},      // unknown user
		{"check-config", "stray", "--config", cfgPath},                // argument nobody reads
		{"keygen", "ES256", "--config"},                               // a flag is not a file name
	} {
		if err := run(args); err == nil {
			t.Errorf("%q: no error", args)
		}
	}
}

// addUser adds a local user with this ID to the database behind the config.
func addUser(t *testing.T, cfgPath, email, id string) {
	t.Helper()
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(cfg.Database)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	u, err := st.CreateLocalUser(context.Background(), email, "", true)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.DB().Model(&store.User{}).Where("id = ?", u.ID).Update("id", id).Error; err != nil {
		t.Fatal(err)
	}
}

// Every command that takes an ID accepts one that starts with "-", as it is and after "--".
func TestDashIDs(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "gh.yaml")
	os.WriteFile(cfgPath, []byte("issuer: http://localhost:8080\nlisten: 127.0.0.1:8080\ndata_dir: "+filepath.Join(dir, "data")+"\nlocal: {signup: invite}\n"), 0o600)
	quiet(t)
	const (
		user  = "-UserIdThatLooksLikeAF"
		user2 = "--UserIdWithTwoDashesX"
	)
	addUser(t, cfgPath, "a@example.com", user)
	addUser(t, cfgPath, "b@example.com", user2)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(cfg.Database)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	grantIDs := []string{"-GrantIdThatLooksLikeA", "-GrantIdNumberTwoAbcde"}
	for _, g := range grantIDs {
		if err := st.DB().Create(&store.Grant{ID: g, Realm: config.DefaultRealm, ClientID: "c", UserID: user2, Scopes: []string{"openid"}, AbsoluteExpiresAt: 1 << 40}).Error; err != nil {
			t.Fatal(err)
		}
	}
	st.Close()

	for _, args := range [][]string{
		{"users", "disable", user, "--config", cfgPath},
		{"users", "enable", "--config", cfgPath, user},
		{"users", "disable", "--config", cfgPath, "--", user},
		{"users", "enable", "--config=" + cfgPath, "--", user},
		{"users", "reset-link", user, "--config", cfgPath},
		{"users", "reset-link", "--config", cfgPath, "--", user2},
		{"users", "reset-mfa", user, "--config", cfgPath},
		{"users", "reset-mfa", "--config", cfgPath, "--", user},
		{"grants", "list", "--user", user2, "--config", cfgPath},
		{"grants", "revoke", grantIDs[0], "--config", cfgPath},
		{"grants", "revoke", "--config", cfgPath, "--", grantIDs[1]},
		{"users", "delete", user2, "--config", cfgPath},
		{"users", "delete", "--config", cfgPath, "--", user},
	} {
		if err := run(args); err != nil {
			t.Errorf("%q: %v", args, err)
		}
	}

	st, err = store.Open(cfg.Database)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if list, _ := st.Users(ctx, ""); len(list) != 0 {
		t.Errorf("users left: %v", list)
	}
	events, _ := st.AuditEvents(ctx, "", 100)
	got := map[string]int{}
	for _, e := range events {
		got[e.Event]++
	}
	for event, n := range map[string]int{"user_disabled": 2, "user_enabled": 2, "grant_revoked": 2, "account_deleted": 2} {
		if got[event] != n {
			t.Errorf("%s audited %d times, want %d", event, got[event], n)
		}
	}
}

// quiet sends the commands' output (links, tables) to a file for the test.
func quiet(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "out"))
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = f
	t.Cleanup(func() { os.Stdout = old; f.Close() })
}

// With several realms the admin commands act on the realm --realm names, and refuse to
// guess which one is meant.
func TestRealmFlag(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "gh.yaml")
	os.WriteFile(cfgPath, []byte("listen: 127.0.0.1:8080\ndata_dir: "+filepath.Join(dir, "data")+"\nlocal: {signup: invite}\nrealms:\n"+
		"  - {id: default, issuer: \"http://localhost:8080\"}\n  - {id: acme, issuer: \"http://localhost:8080/realms/acme\"}\n"), 0o600)
	quiet(t)
	if err := run([]string{"users", "invite", "demo@example.com", "--config", cfgPath}); err == nil || !strings.Contains(err.Error(), "--realm") {
		t.Errorf("invite without --realm: %v", err)
	}
	if err := run([]string{"users", "invite", "demo@example.com", "--realm", "nope", "--config", cfgPath}); err == nil {
		t.Error("an unknown realm was accepted")
	}
	if err := run([]string{"users", "invite", "demo@example.com", "--realm", "acme", "--config", cfgPath}); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(cfg.Database)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	if list, _ := st.Realm("acme").Users(ctx, ""); len(list) != 1 {
		t.Errorf("acme has %d users", len(list))
	}
	if list, _ := st.Users(ctx, ""); len(list) != 0 {
		t.Errorf("the invite landed in the default realm too: %v", list)
	}
	if events, _ := st.Realm("acme").AuditEvents(ctx, "", 10); len(events) == 0 {
		t.Error("the invite was not audited in acme")
	}
	for _, args := range [][]string{
		{"users", "list", "--realm", "default", "--config", cfgPath},
		{"grants", "list", "--realm", "acme", "--config", cfgPath},
		{"audit", "--realm", "acme", "--config", cfgPath},
		{"check-config", "--config", cfgPath},
	} {
		if err := run(args); err != nil {
			t.Errorf("%q: %v", args, err)
		}
	}
}

// The groups, roles, attributes and organizations commands, against a throwaway database.
func TestAuthzCommands(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "gh.yaml")
	os.WriteFile(cfgPath, []byte("issuer: http://localhost:8080\nlisten: 127.0.0.1:8080\ndata_dir: "+filepath.Join(dir, "data")+
		"\nlocal: {signup: invite}\nroles: {support: {}}\nattributes: [{name: dept}, {name: tags, type: string_list}, {name: level, type: int}]\n"+
		"organizations: {enabled: true}\n"), 0o600)
	quiet(t)
	if err := run([]string{"users", "invite", "demo@example.com", "--config", cfgPath}); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(cfg.Database)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	list, _ := st.Users(ctx, "")
	id := list[0].ID
	// Flags first, then "--": a user ID may start with "-".
	c := func(args ...string) []string {
		out := []string{args[0], args[1], "--config", cfgPath}
		var pos []string
		for i := 2; i < len(args); i++ {
			if strings.HasPrefix(args[i], "--") && args[i] != id {
				out = append(out, args[i], args[i+1])
				i++
			} else {
				pos = append(pos, args[i])
			}
		}
		return append(append(out, "--"), pos...)
	}
	for _, args := range [][]string{
		c("groups", "create", "eng", "--description", "Engineering"),
		c("groups", "create", "ops", "--parent", "eng"),
		c("groups", "add", "ops", id),
		c("groups", "list"),
		c("groups", "members", "ops"),
		c("users", "grant-role", id, "support"),
		c("users", "set-attribute", id, "dept", "eng"),
		c("users", "set-attribute", id, "tags", "a,b"),
		c("users", "set-attribute", id, "level", "3"),
		c("users", "access", id),
		c("users", "attributes", id),
		c("orgs", "create", "acme", "Acme", "Inc", "--domains", "acme.test"),
		c("orgs", "add-member", "acme", id, "--role", "owner"),
		c("orgs", "invite", "acme", "new@example.com"),
		c("orgs", "update", "acme", "--name", "Acme Corp"),
		c("orgs", "show", "acme"),
		c("orgs", "list"),
	} {
		if err := run(args); err != nil {
			t.Fatalf("%q: %v", args, err)
		}
	}
	for _, args := range [][]string{
		c("groups", "set-parent", "eng", "ops"), // a cycle
		c("groups", "delete", "eng"),            // has a child
		c("users", "grant-role", id, "nope"),
		c("users", "set-attribute", id, "level", "high"),
		c("users", "set-attribute", id, "nope", "x"),
		c("orgs", "create", "acme", "Again"),
		c("orgs", "add-member", "acme", id, "--role", "finance"),
		c("orgs", "frobnicate"),
	} {
		if err := run(args); err == nil {
			t.Errorf("%q: no error", args)
		}
	}
	attrs, _ := st.UserAttributes(ctx, id)
	if len(attrs) != 3 {
		t.Errorf("attributes %v", attrs)
	}
	o, err := st.Org(ctx, "acme")
	if err != nil || o.Name != "Acme Corp" || len(o.Domains) != 1 {
		t.Errorf("org %+v %v", o, err)
	}
	for _, args := range [][]string{
		c("users", "revoke-role", id, "support"),
		c("users", "unset-attribute", id, "dept"),
		c("groups", "remove", "ops", id),
		c("groups", "set-parent", "ops"),
		c("groups", "delete", "eng"),
		c("orgs", "remove-member", "acme", id),
		c("orgs", "delete", "acme"),
	} {
		if err := run(args); err != nil {
			t.Errorf("%q: %v", args, err)
		}
	}
}

// What the CLI does goes on to the realm's webhooks, and the webhooks commands show and
// redeliver what was queued.
func TestWebhookCommands(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "gh.yaml")
	os.WriteFile(cfgPath, []byte("issuer: http://localhost:8080\nlisten: 127.0.0.1:8080\ndata_dir: "+filepath.Join(dir, "data")+
		"\nlocal: {signup: invite}\nwebhooks:\n  - {id: crm, url: \"http://127.0.0.1:9/hooks\", secret: "+testWebhookSecret+", events: [user.created, user.disabled]}\n"), 0o600)
	quiet(t)
	if err := run([]string{"users", "invite", "demo@example.com", "--config", cfgPath}); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(cfg.Database)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	users, _ := st.Users(ctx, "")
	if err := run([]string{"users", "disable", "--config", cfgPath, "--", users[0].ID}); err != nil {
		t.Fatal(err)
	}
	list, _ := st.WebhookDeliveries(ctx, store.WebhookFilter{WebhookID: "crm", Limit: 10})
	if len(list) != 2 || list[0].EventType != "user.disabled" || list[1].EventType != "user.created" {
		t.Fatalf("queued %+v", list)
	}
	st.DB().Exec("UPDATE webhook_deliveries SET status = 'failed'")
	for _, args := range [][]string{
		{"webhooks", "list", "--config", cfgPath},
		{"webhooks", "deliveries", "crm", "--status", "failed", "--config", cfgPath},
		{"webhooks", "deliveries", "crm", "--json", "--config", cfgPath},
		{"webhooks", "redeliver", "crm", strconv.FormatInt(list[0].ID, 10), "--config", cfgPath},
		{"webhooks", "test", "crm", "--config", cfgPath},
		{"webhooks", "secret"},
	} {
		if err := run(args); err != nil {
			t.Errorf("%q: %v", args, err)
		}
	}
	if err := run([]string{"webhooks", "test", "nope", "--config", cfgPath}); err == nil {
		t.Error("tested an unknown webhook")
	}
	pending, _ := st.WebhookDeliveries(ctx, store.WebhookFilter{WebhookID: "crm", Status: store.WebhookPending, Limit: 10})
	if len(pending) != 2 || pending[0].EventType != "webhook.test" || pending[1].ID != list[0].ID {
		t.Fatalf("pending %+v", pending)
	}
}

func TestMetricsListener(t *testing.T) {
	dir := t.TempDir()
	cfg, err := config.Parse([]byte("issuer: http://localhost:8080\ndata_dir: "+filepath.Join(dir, "data")+"\nmetrics: {listen: \"127.0.0.1:0\"}\n"), dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := openStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	tel, err := telemetry.Setup(context.Background(), cfg, "v1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	defer tel.Shutdown(context.Background())
	m, err := metrics.New(tel.Meters, "v1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	h, _, err := newHandler(cfg, st, slog.New(slog.DiscardHandler), m, nil, configFile{})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	mux := metricsMux(h, tel.Prometheus)
	for _, c := range []struct{ path, want string }{
		{"/metrics", `gatehouse_build_info{version="v1.2.3"} 1`},
		{"/metrics", `target_info{service_name="gatehouse",service_version="v1.2.3"`},
		{"/metrics", "go_goroutine_count"}, // the runtime instrumentation
		{"/healthz", `"ok"`},
		{"/readyz", `"migrations":"ok"`},
	} {
		path, want := c.path, c.want
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), want) {
			t.Errorf("%s: %d %s", path, rec.Code, rec.Body.String()[:min(200, rec.Body.Len())])
		}
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/authorize", nil))
	if rec.Code != 404 {
		t.Errorf("the metrics listener serves the provider: %d", rec.Code)
	}
}

func TestRuntimeCommands(t *testing.T) {
	// With admin.runtime_config: true, they go in the database, and the config file's own
	// are read-only; left unset, everything is changed in the config file.
	for _, inFile := range []bool{false, true} {
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "gh.yaml")
		extra := "admin: {runtime_config: true}\n"
		if inFile {
			extra = "# the roles\n"
		}
		os.WriteFile(cfgPath, []byte("issuer: http://localhost:8080\nlisten: 127.0.0.1:8080\ndata_dir: "+filepath.Join(dir, "data")+
			"\nlocal: {signup: invite}\n"+extra+"roles: {support: {}}\n"), 0o600)
		def := func(name, body string) string {
			p := filepath.Join(dir, name)
			os.WriteFile(p, []byte(body), 0o600)
			return p
		}
		res := def("res.json", `{"url": "https://api.example.com", "access": {"any_user": true}}`)
		cl := def("cl.json", `{"client_id": "svc", "token_endpoint_auth_method": "client_secret_post", "grant_types": ["client_credentials"], "resources": ["https://api.example.com"]}`)
		role := def("role.json", `{"includes": ["support"]}`)
		quiet(t)
		for _, args := range [][]string{
			{"resources", "create", res},
			{"clients", "create", cl},
			{"clients", "rotate-secret", "svc"},
			{"clients", "list"},
			{"clients", "show", "svc"},
			{"roles", "create", "lead", role},
			{"roles", "list"},
			{"roles", "delete", "lead"},
			{"clients", "delete", "svc"},
		} {
			if err := run(append(args, "--config", cfgPath)); err != nil {
				t.Fatalf("file %v: %v: %v", inFile, args, err)
			}
		}
		err := run([]string{"roles", "delete", "support", "--config", cfgPath})
		raw, _ := os.ReadFile(cfgPath)
		if !inFile {
			if err == nil || !strings.Contains(err.Error(), "config file") {
				t.Errorf("deleting a configured role: %v", err)
			}
			if strings.Contains(string(raw), "api.example.com") {
				t.Errorf("the database's resource is in the file:\n%s", raw)
			}
			continue
		}
		if err != nil {
			t.Errorf("deleting a role in the file: %v", err)
		}
		cfg, err := config.Load(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if len(cfg.Resources) != 1 || len(cfg.Clients) != 0 || cfg.Roles.Has("support") || cfg.Roles.Has("lead") || !strings.Contains(string(raw), "# the roles") {
			t.Errorf("the file after the commands:\n%s", raw)
		}
	}
}

// testWebhookSecret is a signing secret for tests only: whsec_ and the base64 of a fixed
// phrase, built here so that it never looks like a live key.
var testWebhookSecret = "whsec_" + base64.StdEncoding.EncodeToString([]byte("gatehouse test webhook signing key"))
