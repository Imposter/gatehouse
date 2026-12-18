package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/store"
)

func TestAdopt(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "gatehouse.yaml")
	src := "# two realms\ndata_dir: " + filepath.Join(dir, "data") + `
local: {signup: invite}
realms:
  - id: default
    issuer: http://localhost:8080
  - id: acme
    issuer: http://localhost:8080/acme
    roles:
      support: {}
`
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	root, err := openStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	put := func(realm, kind, name, spec, hash string) {
		t.Helper()
		st := root.Realm(realm)
		v, _, _ := st.ConfigState(ctx)
		if _, err := st.ChangeConfig(ctx, v, store.ConfigChange{Kind: kind, Name: name, Create: true, Put: &store.ConfigEntity{Spec: spec, SecretHash: hash}}); err != nil {
			t.Fatal(err)
		}
	}
	put("default", config.KindResource, "https://api.example.com", `{"url":"https://api.example.com","access":{"any_user":true},"introspection":{"client_id":"api"}}`, config.HashSecret("intro-secret"))
	put("default", config.KindClient, "svc", `{"client_id":"svc","token_endpoint_auth_method":"client_secret_post","grant_types":["client_credentials"],"resources":["https://api.example.com"]}`, config.HashSecret("svc-secret"))
	put("acme", config.KindRole, "app.lead", `{"includes":["support"]}`, "")
	root.Close()

	var out, msgs strings.Builder
	if err := adopt(path, true, &out, &msgs); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(path); string(raw) != src || !strings.Contains(out.String(), "client_id: svc") {
		t.Errorf("dry run: the file changed, or the output lacks svc:\n%s", out.String())
	}
	if err := adopt(path, false, io.Discard, &msgs); err != nil {
		t.Fatal(err)
	}
	cfg, err = config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	def, acme := cfg.Realm("default"), cfg.Realm("acme")
	if c := def.Client("svc"); c == nil || !c.CheckSecret("svc-secret") {
		t.Error("svc, or its secret, didn't move")
	}
	if r := def.Resource("https://api.example.com"); r == nil || r.Introspection == nil || !r.Introspection.Check("intro-secret") {
		t.Error("the resource, or its introspection secret, didn't move")
	}
	if !acme.Roles.Has("app.lead") || def.Roles.Has("app.lead") {
		t.Error("the role didn't move into its realm")
	}
	if cfg.RuntimeEnabled() {
		t.Error("admin.runtime_config isn't false")
	}
	raw, _ := os.ReadFile(path)
	if !strings.Contains(string(raw), "# two realms") {
		t.Error("the comment is gone")
	}
	root, err = openStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []string{"default", "acme"} {
		if _, ents, _ := root.Realm(r).ConfigState(ctx); len(ents) != 0 {
			t.Errorf("realm %s: %d left in the database", r, len(ents))
		}
	}

	// Again: nothing to do. One in the file and the database both: refused.
	msgs.Reset()
	if err := adopt(path, false, io.Discard, &msgs); err != nil || !strings.Contains(msgs.String(), "nothing to adopt") {
		t.Errorf("again: %v %q", err, msgs.String())
	}
	st := root.Realm("acme")
	v, _, _ := st.ConfigState(ctx)
	st.ChangeConfig(ctx, v, store.ConfigChange{Kind: config.KindRole, Name: "support", Create: true, Put: &store.ConfigEntity{Spec: `{}`}})
	root.Close()
	if err := adopt(path, false, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "in the config file and the database") {
		t.Errorf("both: %v", err)
	}
	if now, _ := os.ReadFile(path); string(now) != string(raw) {
		t.Error("a refused adopt changed the file")
	}
}
