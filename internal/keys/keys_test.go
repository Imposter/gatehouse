package keys

import (
	"os"
	"path/filepath"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

func TestEveryAlgorithm(t *testing.T) {
	dir := t.TempDir()
	s, err := Load(dir, Supported, jose.ES256, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.JWKS().Keys) != len(Supported) {
		t.Fatalf("JWKS has %d keys, want %d", len(s.JWKS().Keys), len(Supported))
	}
	for _, alg := range Supported {
		st, err := os.Stat(filepath.Join(dir, FileName(alg)))
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("%s key file: %v %v", alg, err, st)
		}
		tok, err := s.Sign(TypAccess, jwt.Claims{Subject: "x"}, string(alg))
		if err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
		var out jwt.Claims
		if err := s.Verify(tok, TypAccess, &out); err != nil || out.Subject != "x" {
			t.Errorf("%s verify: %v", alg, err)
		}
		if err := s.Verify(tok, TypID, &out); err == nil {
			t.Errorf("%s: an access token verified as an ID token", alg)
		}
	}
	// Reloading keeps the same keys.
	s2, err := Load(dir, Supported, jose.ES256, nil)
	if err != nil || s2.KID() != s.KID() {
		t.Fatalf("reload changed keys: %v", err)
	}
	if _, err := s.Sign(TypAccess, jwt.Claims{}, "HS256"); err == nil {
		t.Error("HS256 signing allowed")
	}
}

func TestRotation(t *testing.T) {
	dir := t.TempDir()
	old, _ := Load(filepath.Join(dir, "old"), []jose.SignatureAlgorithm{jose.ES256}, jose.ES256, nil)
	tok, _ := old.Sign(TypAccess, jwt.Claims{Subject: "x"})
	prev, _ := ParsePrevious("ES256:" + filepath.Join(dir, "old", FileName(jose.ES256)))
	cur, err := Load(filepath.Join(dir, "new"), []jose.SignatureAlgorithm{jose.ES256}, jose.ES256, []Previous{prev})
	if err != nil {
		t.Fatal(err)
	}
	if len(cur.JWKS().Keys) != 2 {
		t.Errorf("JWKS has %d keys", len(cur.JWKS().Keys))
	}
	var out jwt.Claims
	if err := cur.Verify(tok, TypAccess, &out); err != nil {
		t.Errorf("token from the previous key: %v", err)
	}
	// A retired key can't be claimed for another algorithm.
	bad, _ := ParsePrevious("RS256:" + filepath.Join(dir, "old", FileName(jose.ES256)))
	if _, err := Load(filepath.Join(dir, "x"), []jose.SignatureAlgorithm{jose.ES256}, jose.ES256, []Previous{bad}); err == nil {
		t.Error("EC key accepted as RS256")
	}
}

// The header's alg must match the key's algorithm (no algorithm confusion).
func TestAlgorithmBoundToKey(t *testing.T) {
	s, _ := Load(t.TempDir(), []jose.SignatureAlgorithm{jose.RS256, jose.PS256}, jose.RS256, nil)
	tok, _ := s.Sign(TypAccess, jwt.Claims{Subject: "x"}, "PS256")
	var out jwt.Claims
	if err := s.Verify(tok, TypAccess, &out); err != nil {
		t.Fatal(err)
	}
	if s.current[jose.RS256].kid == s.current[jose.PS256].kid {
		t.Error("RS256 and PS256 share a key")
	}
}
