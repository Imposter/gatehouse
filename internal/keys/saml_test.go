package keys

import (
	"crypto/ecdsa"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadCertKey(t *testing.T) {
	dir := t.TempDir()
	kp, cp := filepath.Join(dir, "k.key"), filepath.Join(dir, "k.crt")
	k, err := LoadCertKey(kp, cp, "ecdsa", "test", true)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := k.Signer.(*ecdsa.PrivateKey); !ok || k.RSA() != nil || k.Cert.Subject.CommonName != "test" {
		t.Fatalf("generated %T %v", k.Signer, k.Cert.Subject)
	}
	if fi, _ := os.Stat(kp); fi.Mode().Perm() != 0o600 {
		t.Errorf("key mode %v", fi.Mode())
	}
	// Read again: the same key.
	again, err := LoadCertKey(kp, cp, "ecdsa", "test", true)
	if err != nil || !again.Cert.Equal(k.Cert) {
		t.Fatalf("reload: %v", err)
	}
	// Without generate, missing files are an error.
	if _, err := LoadCertKey(filepath.Join(dir, "none.key"), filepath.Join(dir, "none.crt"), "rsa", "x", false); err == nil {
		t.Error("missing files accepted")
	}
	// A certificate of another key is refused.
	kp2, cp2 := filepath.Join(dir, "o.key"), filepath.Join(dir, "o.crt")
	if _, err := LoadCertKey(kp2, cp2, "ecdsa", "other", true); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCertKey(kp, cp2, "ecdsa", "x", false); err == nil {
		t.Error("mismatched certificate accepted")
	}
	certs, err := LoadCertificates([]string{cp, cp2})
	if err != nil || len(certs) != 2 {
		t.Errorf("certificates: %v %d", err, len(certs))
	}
}
