package server

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/store"
)

// With a config file and admin.runtime_config left unset, clients, resources and roles
// are changed in the file.
func TestEntitiesInConfigFile(t *testing.T) {
	e := newEnv(t, "#configfile\n")
	ctx := context.Background()
	load := func() (*config.Config, string) {
		t.Helper()
		raw, err := os.ReadFile(e.configFile)
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := config.Load(e.configFile)
		if err != nil {
			t.Fatalf("the file doesn't load: %v\n%s", err, raw)
		}
		return cfg, string(raw)
	}
	refusedWith := func(err error, code string) bool {
		var re *ErrRefused
		return errors.As(err, &re) && re.Code == code
	}

	// A new client with a secret: the file has its hash.
	svc := `{"client_id": "svc", "name": "Service", "token_endpoint_auth_method": "client_secret_post", "redirect_uris": ["https://svc.example.com/cb"], "access": {"any_user": true}}`
	ch, err := e.gh.PutEntity(ctx, config.KindClient, "", []byte(svc), true, "test")
	if err != nil || ch.Secret == "" || ch.Entity.Source != config.SourceConfig {
		t.Fatalf("create: %v %+v", err, ch)
	}
	cfg, raw := load()
	if c := cfg.Client("svc"); c == nil || !c.CheckSecret(ch.Secret) {
		t.Fatalf("the file's svc doesn't take the secret:\n%s", raw)
	}
	if !strings.Contains(raw, "#configfile") {
		t.Error("the file's comments are gone")
	}
	if _, err := e.gh.PutEntity(ctx, config.KindClient, "", []byte(svc), true, "test"); !errors.Is(err, store.ErrConflict) {
		t.Errorf("create again: %v", err)
	}

	// An update keeps the secret; a rotation replaces it.
	upd, err := e.gh.PutEntity(ctx, config.KindClient, "svc", []byte(strings.Replace(svc, "Service", "The service", 1)), false, "test")
	if err != nil || upd.Secret != "" {
		t.Fatalf("update: %v %+v", err, upd)
	}
	if cfg, _ := load(); cfg.Client("svc").Name != "The service" || !cfg.Client("svc").CheckSecret(ch.Secret) {
		t.Error("the update lost the name or the secret")
	}
	rot, err := e.gh.RotateEntitySecret(ctx, config.KindClient, "svc", "test")
	if err != nil {
		t.Fatal(err)
	}
	if cfg, _ := load(); !cfg.Client("svc").CheckSecret(rot.Secret) || cfg.Client("svc").CheckSecret(ch.Secret) {
		t.Error("rotation")
	}

	// The config file's own entities can be changed too.
	if _, err := e.gh.PutEntity(ctx, config.KindClient, "web", []byte(`{"name": "Web", "redirect_uris": ["https://app.example.com/cb"], "access": {"any_user": true}}`), false, "test"); err != nil {
		t.Fatalf("update web: %v", err)
	}
	if cfg, _ := load(); cfg.Client("web").Name != "Web" || !cfg.Client("web").CheckSecret(e.webCSec) {
		t.Error("web lost its secret or wasn't changed")
	}

	// Roles are a mapping, and a role another depends on can't go.
	if _, err := e.gh.PutEntity(ctx, config.KindRole, "app.lead", []byte(`{"emails": ["lead@example.com"]}`), true, "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.gh.PutEntity(ctx, config.KindRole, "app.head", []byte(`{"includes": ["app.lead"]}`), true, "test"); err != nil {
		t.Fatal(err)
	}
	if err := e.gh.DeleteEntity(ctx, config.KindRole, "app.lead", "test"); !refusedWith(err, "invalid_definition") {
		t.Errorf("deleting an included role: %v", err)
	}
	for _, n := range []string{"app.head", "app.lead"} {
		if err := e.gh.DeleteEntity(ctx, config.KindRole, n, "test"); err != nil {
			t.Fatal(err)
		}
	}
	if cfg, _ := load(); cfg.Roles.Has("app.lead") {
		t.Error("the role is still there")
	}

	// What the file can't take is refused, and the file stays as it was.
	_, before := load()
	for _, bad := range []struct{ kind, spec string }{
		{config.KindClient, `{"client_id": "x", "redirect_uris": ["https://x.example.com/cb"], "resources": ["https://nowhere.example.com"]}`},
		{config.KindClient, `{"client_id": "y", "redirect_uris": ["https://y.example.com/cb"], "theme": "nope"}`},
		{config.KindClient, `{"client_id": "z", "redirect_uris": ["https://z.example.com/cb"], "secret_hash": "sha256:00"}`},
	} {
		if _, err := e.gh.PutEntity(ctx, bad.kind, "", []byte(bad.spec), true, "test"); !refusedWith(err, "invalid_definition") {
			t.Errorf("%s: %v", bad.spec, err)
		}
	}
	if _, after := load(); after != before {
		t.Error("a refused change changed the file")
	}
	if err := e.gh.DeleteEntity(ctx, config.KindClient, "nobody", "test"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("deleting what isn't there: %v", err)
	}

	// An entity the database has is still changed there.
	v, _, _ := e.store.ConfigState(ctx)
	if _, err := e.store.ChangeConfig(ctx, v, store.ConfigChange{Kind: config.KindRole, Name: "legacy", Put: &store.ConfigEntity{Spec: `{"emails": ["old@example.com"]}`}, Create: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.gh.PutEntity(ctx, config.KindRole, "legacy", []byte(`{"emails": ["new@example.com"]}`), false, "test"); err != nil {
		t.Fatal(err)
	}
	if _, ents, _ := e.store.ConfigState(ctx); len(ents) != 1 || !strings.Contains(ents[0].Spec, "new@") {
		t.Errorf("the database's role: %+v", ents)
	}
	if _, raw := load(); strings.Contains(raw, "legacy") {
		t.Error("the database's role went in the file")
	}
	if _, err := e.gh.PutEntity(ctx, config.KindRole, "legacy", []byte(`{}`), true, "test"); !errors.Is(err, store.ErrConflict) {
		t.Errorf("creating one the database has: %v", err)
	}

	if e.reloads != 8 {
		t.Errorf("%d reloads, want one per change saved", e.reloads)
	}
}

// A client in the file with ${NAME} references can be changed from the console: the
// references it leaves as they are stay in the file, its secret's included.
func TestEntityInConfigFileWithEnvRefs(t *testing.T) {
	t.Setenv("CAIRN_SECRET_HASH", config.HashSecret("cairn-test-value"))
	t.Setenv("CAIRN_URL", "https://cairn.example.com")
	e := newEnv(t, "#configfile\n", "clients+:\n  - client_id: cairn\n    name: Cairn\n    secret_hash: ${CAIRN_SECRET_HASH}\n    redirect_uris: [\"${CAIRN_URL}/cb\"]\n    access: {any_user: true}\n")
	ctx := context.Background()
	x, err := e.gh.EntityByName(ctx, config.KindClient, "cairn")
	if err != nil {
		t.Fatal(err)
	}
	// What the console sends back: the definition as loaded, with a new name.
	spec := strings.Replace(string(x.Spec), `"Cairn"`, `"Cairn notes"`, 1)
	if _, err := e.gh.PutEntity(ctx, config.KindClient, "cairn", []byte(spec), false, "test"); err != nil {
		t.Fatalf("update: %v", err)
	}
	raw, err := os.ReadFile(e.configFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"secret_hash: ${CAIRN_SECRET_HASH}", "${CAIRN_URL}/cb", "Cairn notes"} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("the file lacks %q:\n%s", want, raw)
		}
	}
	cfg, err := config.Load(e.configFile)
	if err != nil {
		t.Fatal(err)
	}
	if c := cfg.Client("cairn"); c == nil || !c.CheckSecret("cairn-test-value") || c.RedirectURIs[0] != "https://cairn.example.com/cb" {
		t.Errorf("cairn after the update: %+v", c)
	}

	// A changed value replaces its reference; a new ${ is still refused.
	spec2 := strings.Replace(spec, "https://cairn.example.com/cb", "https://notes.example.com/cb", 1)
	if _, err := e.gh.PutEntity(ctx, config.KindClient, "cairn", []byte(spec2), false, "test"); err != nil {
		t.Fatalf("update 2: %v", err)
	}
	if raw, _ := os.ReadFile(e.configFile); strings.Contains(string(raw), "${CAIRN_URL}") || !strings.Contains(string(raw), "https://notes.example.com/cb") {
		t.Errorf("the changed redirect URI:\n%s", raw)
	}
	spec3 := strings.Replace(spec, `"Cairn notes"`, `"${OTHER}"`, 1)
	if _, err := e.gh.PutEntity(ctx, config.KindClient, "cairn", []byte(spec3), false, "test"); err == nil {
		t.Error("a new ${ reference was written")
	}
}
