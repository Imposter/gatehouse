package config

import (
	"errors"
	"strings"
	"testing"
)

func TestWithRuntime(t *testing.T) {
	c, err := Parse([]byte(base+`
resources: [{url: "https://api.example.com", access: {any_user: true}}]
clients: [{client_id: app, redirect_uris: ["https://app.example.com/cb"], access: {any_user: true}}]
roles: {admin: {emails: [alice@example.com]}}
`), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if !c.RuntimeEnabled() {
		t.Error("runtime config is on unless turned off")
	}
	good := &Client{ID: "svc", TokenEndpointAuthMethod: "client_secret_basic", SecretHash: "sha256:" + strings.Repeat("ab", 32), GrantTypes: []string{"client_credentials"},
		Resources: []string{"https://runtime.example.com"}}
	rt := Runtime{
		Resources: []*Resource{{URL: "https://runtime.example.com", Access: &Access{AnyUser: true}}},
		Clients: []*Client{
			good,
			{ID: "app", RedirectURIs: []string{"https://x.example.com/cb"}, Access: &Access{AnyUser: true}}, // the file's
			{ID: "nowhere", RedirectURIs: []string{"https://x.example.com/cb"}, Access: &Access{AnyUser: true}, Resources: []string{"https://missing.example.com"}},
		},
		Roles: RoleSet{"editor": {Includes: []string{"admin"}}, "lost": {Includes: []string{"missing"}}},
	}

	// Strict: the first entity that doesn't fit is the answer, and there is no snapshot.
	if n, errs := c.WithRuntime(rt, true); n != nil || len(errs) != 1 {
		t.Fatalf("strict: %v %v", n, errs)
	}
	if _, errs := c.WithRuntime(Runtime{Clients: rt.Clients[1:2]}, true); len(errs) != 1 || !errors.Is(errs[0], ErrDefinedInConfig) {
		t.Errorf("a client the file defines: %v", errs)
	}

	// Tolerant: the rest is in, the misfits reported.
	n, errs := c.WithRuntime(rt, false)
	if n == nil {
		t.Fatal("no snapshot")
	}
	bad := map[string]bool{}
	for _, e := range errs {
		bad[e.Kind+" "+e.Name] = true
	}
	if len(errs) != 3 || !bad["client app"] || !bad["client nowhere"] || !bad["role lost"] {
		t.Errorf("errors %v", errs)
	}
	if n.Client("svc") == nil || n.Resource("https://runtime.example.com") == nil || n.Roles["editor"] == nil {
		t.Error("the entities that fit are missing")
	}
	if n.Client("nowhere") != nil || n.Roles["lost"] != nil {
		t.Error("an entity that doesn't fit is in")
	}
	for kind, name := range map[string]string{KindClient: "svc", KindResource: "https://runtime.example.com", KindRole: "editor"} {
		if got := n.Source(kind, name); got != SourceDatabase {
			t.Errorf("%s %s: source %q", kind, name, got)
		}
	}
	if n.Source(KindClient, "app") != SourceConfig || n.Source(KindRole, "admin") != SourceConfig {
		t.Error("the file's entities are its own")
	}
	// The loaded configuration is untouched.
	if c.Client("svc") != nil || c.Roles["editor"] != nil || len(c.Clients) != 1 {
		t.Error("the snapshot changed the configuration it came from")
	}
}
