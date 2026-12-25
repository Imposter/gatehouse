package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func applePEM(t *testing.T, curve elliptic.Curve) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func TestAppleUpstream(t *testing.T) {
	key := applePEM(t, elliptic.P256())
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "k.p8"), []byte(key), 0o600); err != nil {
		t.Fatal(err)
	}
	parse := func(rest string) (*Config, error) {
		return Parse([]byte("issuer: https://auth.example.com\nupstreams:\n  - {id: apple, type: apple, client_id: com.example.web, "+rest+"}\n"), dir)
	}
	const ids = "team_id: TEAM123456, key_id: KEY1234567, "
	// The key from a file, and from an environment variable in the shapes people store one.
	good := map[string]string{"file": "private_key_file: k.p8"}
	for name, v := range map[string]string{"as it is": key, "one line": strings.ReplaceAll(key, "\n", " "), "escaped": strings.ReplaceAll(key, "\n", `\n`)} {
		env := "TEST_APPLE_KEY_" + strings.ToUpper(strings.ReplaceAll(name, " ", "_"))
		t.Setenv(env, v)
		good[name] = `private_key: "${` + env + `}"`
	}
	for name, k := range good {
		c, err := parse("apple: {" + ids + k + "}")
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if up := c.Upstream("apple"); up.Name != "Apple" || strings.Join(up.Scopes, " ") != "name email" || up.Apple.Key() == nil {
			t.Errorf("%s: %+v", name, up)
		}
	}
	// As a preset, like the other well-known providers.
	if c, err := Parse([]byte("issuer: https://auth.example.com\nupstreams:\n  - {id: apple, preset: apple, client_id: com.example.web, apple: {"+ids+"private_key_file: k.p8}}\n"), dir); err != nil || !c.Upstream("apple").IsApple() {
		t.Errorf("preset: %v", err)
	}
	t.Setenv("TEST_APPLE_P384", strings.ReplaceAll(applePEM(t, elliptic.P384()), "\n", " "))
	const file = "private_key_file: k.p8"
	for name, rest := range map[string]string{
		"no apple":      "name: X",
		"no key":        "apple: {" + ids + "}",
		"both keys":     "apple: {" + ids + file + ", private_key: x}",
		"not a key":     "apple: {" + ids + "private_key: hunter2}",
		"another curve": "apple: {" + ids + `private_key: "${TEST_APPLE_P384}"}`,
		"team id":       "apple: {team_id: team, key_id: KEY1234567, " + file + "}",
		"client secret": "client_secret: x, apple: {" + ids + file + "}",
		"issuer":        `issuer: "https://appleid.apple.com", apple: {` + ids + file + "}",
		"scope":         "scopes: [openid], apple: {" + ids + file + "}",
	} {
		if _, err := parse(rest); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: the key is in the error: %v", name, err)
		}
	}
	if _, err := parseUpstreams(t, "  - {id: g, issuer: \"https://accounts.google.com\", client_id: a, apple: {team_id: TEAM123456}}\n"); err == nil {
		t.Error("apple: accepted on another type")
	}
}
