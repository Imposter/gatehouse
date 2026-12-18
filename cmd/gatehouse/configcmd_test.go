package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Imposter/gatehouse/internal/config"
)

func TestConfigCommand(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "gatehouse.yaml")
	src := "# The test realm\nissuer: https://id.example.com\nlocal:\n  signup: invite # who may sign up\n"
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := func(stdin string, args ...string) (string, error) {
		var out strings.Builder
		err := configCmd(append(args, "--config", path), strings.NewReader(stdin), &out, io.Discard)
		return out.String(), err
	}
	for _, args := range [][]string{
		{"set", "local.signup", "open"},
		{"set", "local.signup_domains", "[example.com]"},
		{"set", "passkeys.rp_name", "true", "--string"},
		{"append", "local.signup_domains", "example.org"},
		{"set", "smtp", "{host: smtp.example.com, username: id, password: old, from: id@example.com}"},
	} {
		if _, err := cmd("", args...); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}
	if _, err := cmd("s3cret-password\n", "set-secret", "smtp.password"); err != nil {
		t.Fatal(err)
	}
	if _, err := cmd("", "set", "local.signup", "sometimes"); err == nil {
		t.Error("an invalid value was saved")
	}
	if got, err := cmd("", "get", "local.signup"); err != nil || got != "open\n" {
		t.Errorf("get: %q %v", got, err)
	}
	if got, err := cmd("", "get", "local"); err != nil || !strings.Contains(got, "example.org") {
		t.Errorf("get local: %q %v", got, err)
	}
	raw, _ := os.ReadFile(path)
	for _, want := range []string{"# The test realm", "# who may sign up", `rp_name: "true"`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("missing %q:\n%s", want, raw)
		}
	}
	if _, err := cmd("", "unset", "local.signup_domains"); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil || cfg.Local.Signup != "open" || len(cfg.Local.SignupDomains) != 0 || cfg.Passkeys.RPName != "true" || cfg.SMTP.Password != "s3cret-password" {
		t.Errorf("loaded: %v %+v", err, cfg.Local)
	}
	if files, _ := os.ReadDir(filepath.Join(dir, "secrets")); len(files) != 1 {
		t.Errorf("secret files: %v", files)
	}
	for _, bad := range [][]string{{}, {"get"}, {"set", "a"}, {"frob", "a"}, {"get", "a", "--string"}} {
		if _, err := cmd("", bad...); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
