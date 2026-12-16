package keys

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadGeneratesAndReloads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k.pem")
	a, err := Load(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(path)
	if st.Mode().Perm() != 0o600 {
		t.Errorf("key file mode %v", st.Mode().Perm())
	}
	b, err := Load(path, nil)
	if err != nil || a.KID() != b.KID() {
		t.Fatalf("reload changed the key: %v", err)
	}
	tok, err := a.Sign(TypAccess, map[string]any{"sub": "x"})
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := b.Verify(tok, TypAccess, &out); err != nil || out["sub"] != "x" {
		t.Errorf("verify: %v", err)
	}
	if err := b.Verify(tok, TypID, &out); err == nil {
		t.Error("an access token verified as an ID token")
	}
}

func TestRotation(t *testing.T) {
	dir := t.TempDir()
	old, _ := Load(filepath.Join(dir, "old.pem"), nil)
	tok, _ := old.Sign(TypAccess, map[string]any{"sub": "x"})
	cur, err := Load(filepath.Join(dir, "new.pem"), []string{filepath.Join(dir, "old.pem")})
	if err != nil {
		t.Fatal(err)
	}
	if len(cur.JWKS().Keys) != 2 {
		t.Errorf("JWKS has %d keys", len(cur.JWKS().Keys))
	}
	var out map[string]any
	if err := cur.Verify(tok, TypAccess, &out); err != nil {
		t.Errorf("token from the previous key: %v", err)
	}
}
