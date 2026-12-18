package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"

	"github.com/Imposter/gatehouse/internal/config"
)

const runtimeAPI = "https://runtime.example.com/api"

// clientCredentials asks for a client credentials token.
func (e *env) clientCredentials(id, secret, resource string) (int, tokenReply) {
	e.t.Helper()
	st, out := e.postForm("/token", url.Values{"grant_type": {"client_credentials"}, "resource": {resource}}, id, secret, nil)
	var tok tokenReply
	if st == 200 {
		out.into(&tok)
	}
	return st, tok
}

func TestRuntimeClientLifecycle(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	res := as[EntityChange](e.mustAdmin(201, "POST", "/resources", config.Resource{URL: runtimeAPI, Name: "Runtime API", Access: &config.Access{AnyUser: true}}))
	if res.Entity.Source != "database" || res.Secret != "" || res.Entity.Name != runtimeAPI {
		t.Fatalf("resource %+v", res)
	}
	created := as[EntityChange](e.mustAdmin(201, "POST", "/clients", config.Client{
		ID: "svc", TokenEndpointAuthMethod: "client_secret_basic",
		GrantTypes: []string{"client_credentials"}, Resources: []string{runtimeAPI},
	}))
	if created.Secret == "" || !created.Entity.HasSecret || created.Entity.Source != "database" {
		t.Fatalf("created %+v", created)
	}
	// The secret is shown once: never again, nor its hash.
	got := e.mustAdmin(200, "GET", "/clients/svc", nil)
	if strings.Contains(got.String(), created.Secret) || strings.Contains(got.String(), "sha256:") {
		t.Errorf("the client shows its secret: %s", got)
	}
	if st, tok := e.clientCredentials("svc", created.Secret, runtimeAPI); st != 200 || atClaims(t, tok.AccessToken).Audience != runtimeAPI {
		t.Fatalf("token %d %+v", st, tok)
	}
	// A new secret replaces the old one at once.
	rotated := as[EntityChange](e.mustAdmin(200, "POST", "/clients/svc/secret", nil))
	if rotated.Secret == "" || rotated.Secret == created.Secret {
		t.Fatalf("rotated %+v", rotated)
	}
	if st, _ := e.clientCredentials("svc", created.Secret, runtimeAPI); st != 401 {
		t.Errorf("old secret still works: %d", st)
	}
	if st, _ := e.clientCredentials("svc", rotated.Secret, runtimeAPI); st != 200 {
		t.Errorf("new secret refused: %d", st)
	}
	// Replacing the definition keeps the secret.
	e.mustAdmin(200, "PUT", "/clients/svc", config.Client{Name: "Service", TokenEndpointAuthMethod: "client_secret_basic",
		GrantTypes: []string{"client_credentials"}, Resources: []string{runtimeAPI}})
	if c := e.gh.cfg().Client("svc"); c == nil || c.Name != "Service" {
		t.Fatalf("updated client %+v", c)
	}
	if st, _ := e.clientCredentials("svc", rotated.Secret, runtimeAPI); st != 200 {
		t.Errorf("secret lost in the update: %d", st)
	}
	// The resource can't go while the client needs it.
	if st, out := e.admin("DELETE", "/resource?url="+url.QueryEscape(runtimeAPI), nil); st != 400 || out.Error != "invalid_definition" {
		t.Errorf("deleting a resource a client uses: %d %v", st, out)
	}
	list := e.mustAdmin(200, "GET", "/clients", nil)
	var clients struct {
		Clients []adminClientItem `json:"clients"`
	}
	list.into(&clients)
	sources := map[string]string{}
	for _, c := range clients.Clients {
		sources[c.ID] = c.Source
	}
	if sources["web"] != "config" || sources["svc"] != "database" {
		t.Errorf("sources %v", sources)
	}
	e.mustAdmin(204, "DELETE", "/clients/svc", nil)
	if st, _ := e.clientCredentials("svc", rotated.Secret, runtimeAPI); st != 401 {
		t.Errorf("deleted client still works: %d", st)
	}
	e.mustAdmin(204, "DELETE", "/resource?url="+url.QueryEscape(runtimeAPI), nil)
	// Every change was audited.
	events := as[struct {
		Events []struct {
			Event string `json:"event"`
		} `json:"events"`
	}](e.mustAdmin(200, "GET", "/audit?limit=50", nil))
	seen := map[string]bool{}
	for _, ev := range events.Events {
		seen[ev.Event] = true
	}
	for _, want := range []string{"resource_created", "client_created", "client_secret_rotated", "client_updated", "client_deleted", "resource_deleted"} {
		if !seen[want] {
			t.Errorf("no %s in the audit log", want)
		}
	}
}

func TestRuntimeRolesAndValidation(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	cases := []struct {
		name, method, path string
		body               any
		status             int
		code               string
	}{
		{"configured client", "PUT", "/clients/web", config.Client{ID: "web"}, 409, "configured_entity"},
		{"configured client id", "POST", "/clients", config.Client{ID: "web", RedirectURIs: []string{"https://a.example.com/cb"}, Access: &config.Access{AnyUser: true}}, 409, "configured_entity"},
		{"unknown field", "POST", "/clients", json.RawMessage(`{"client_id": "x", "secret_hash": "sha256:00"}`), 400, "invalid_definition"},
		{"unknown resource", "POST", "/clients", config.Client{ID: "x", RedirectURIs: []string{"https://a.example.com/cb"}, Access: &config.Access{AnyUser: true}, Resources: []string{"https://nowhere.example.com"}}, 400, "invalid_definition"},
		{"no redirect", "POST", "/clients", config.Client{ID: "x", Access: &config.Access{AnyUser: true}}, 400, "invalid_definition"},
		{"bad id", "POST", "/clients", config.Client{ID: "a b"}, 400, "invalid_definition"},
		{"configured resource", "POST", "/resources", config.Resource{URL: resourceURL, Access: &config.Access{AnyUser: true}}, 409, "configured_entity"},
		{"configured role", "POST", "/roles/admin", config.Role{Access: config.Access{Emails: []string{"x@example.com"}}}, 409, "configured_entity"},
		{"role includes nothing", "POST", "/roles/editor", config.Role{Includes: []string{"missing"}}, 400, "invalid_definition"},
	}
	for _, c := range cases {
		if st, out := e.admin(c.method, c.path, c.body); st != c.status || out.Error != c.code {
			t.Errorf("%s: %d %v, want %d %s", c.name, st, out, c.status, c.code)
		}
	}
	// A role that includes the configured one; a public client.
	e.mustAdmin(201, "POST", "/roles/editor", config.Role{Includes: []string{"admin"}, Access: config.Access{Emails: []string{"Ed@Example.com"}}})
	if !e.gh.cfg().Roles.Has("editor") || e.gh.cfg().Roles["editor"].Emails[0] != "ed@example.com" {
		t.Errorf("role not in the configuration: %+v", e.gh.cfg().Roles)
	}
	out := as[EntityChange](e.mustAdmin(201, "POST", "/clients", config.Client{ID: "cli", RedirectURIs: []string{"http://127.0.0.1/cb"}, Access: &config.Access{AnyUser: true}}))
	if out.Secret != "" || !e.gh.cfg().Client("cli").Public() {
		t.Errorf("public client %+v", out)
	}
	if st, out := e.admin("POST", "/clients", config.Client{ID: "cli", RedirectURIs: []string{"http://127.0.0.1/cb"}, Access: &config.Access{AnyUser: true}}); st != 409 || out.Error != "conflict" {
		t.Errorf("created twice: %d %v", st, out)
	}
	// The configured role can't be removed from under the runtime one, nor changed here.
	if st, _ := e.admin("DELETE", "/roles/admin", nil); st != 409 {
		t.Errorf("deleting a configured role: %d", st)
	}
	e.mustAdmin(204, "DELETE", "/roles/editor", nil)
	if e.gh.cfg().Roles.Has("editor") {
		t.Error("deleted role still configured")
	}
}

func TestRuntimeConfigDisabled(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "admin+:\n  runtime_config: false\n")
	if st, out := e.admin("POST", "/clients", config.Client{ID: "x"}); st != 403 || out.Error != "runtime_config_disabled" {
		t.Errorf("create with runtime_config false: %d %v", st, out)
	}
	if st, _ := e.admin("GET", "/clients", nil); st != 200 {
		t.Errorf("list: %d", st)
	}
}

// A second instance over the same database sees changes within its sync interval, and
// at once through Redis.
func TestRuntimeConfigAcrossInstances(t *testing.T) {
	t.Parallel()
	for _, withRedis := range []bool{false, true} {
		t.Run(map[bool]string{false: "polling", true: "redis"}[withRedis], func(t *testing.T) {
			t.Parallel()
			var extra []string
			every := 20 * time.Millisecond
			if withRedis {
				mr := miniredis.RunT(t)
				extra = append(extra, "redis: {url: \"redis://"+mr.Addr()+"\"}\n")
				every = time.Hour // only the announcement can bring the change in time
			}
			e := newEnv(t, extra...)
			other, err := New(e.cfg, e.store, e.keys, Options{Logger: slog.New(slog.DiscardHandler), ConfigSyncInterval: every})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { other.Close() })
			ctx, stop := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() { other.RunConfigSync(ctx); close(done) }()
			t.Cleanup(func() { stop(); <-done })
			time.Sleep(100 * time.Millisecond) // subscribed
			wait := func(what string, cond func() bool) {
				t.Helper()
				for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
					if cond() {
						return
					}
				}
				t.Fatalf("the other instance never saw %s", what)
			}
			e.mustAdmin(201, "POST", "/clients", config.Client{ID: "shared", RedirectURIs: []string{"https://s.example.com/cb"}, Access: &config.Access{AnyUser: true}})
			wait("the new client", func() bool { return other.cfg().Client("shared") != nil })
			if other.cfg().Source(config.KindClient, "shared") != "database" {
				t.Error("source")
			}
			e.mustAdmin(204, "DELETE", "/clients/shared", nil)
			wait("the deletion", func() bool { return other.cfg().Client("shared") == nil })
		})
	}
}

// Entity specs use the config file's shape, in JSON.
func TestRuntimeEntityShape(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	got := as[Entity](e.mustAdmin(200, "GET", "/clients/web", nil))
	var spec struct {
		ClientID     string   `json:"client_id"`
		RedirectURIs []string `json:"redirect_uris"`
		FirstParty   bool     `json:"first_party"`
		SecretHash   *string  `json:"secret_hash"`
	}
	if err := json.Unmarshal(got.Spec, &spec); err != nil {
		t.Fatal(err)
	}
	if got.Source != "config" || spec.ClientID != "web" || !spec.FirstParty || len(spec.RedirectURIs) != 1 || spec.SecretHash != nil || !got.HasSecret {
		t.Errorf("web client %+v %+v", got, spec)
	}
}
