package store

import (
	"encoding/base64"
	"strings"
	"testing"
)

// IDs and secrets go on command lines, where a leading "-" would make them look like flags.
func TestRandomStringNoLeadingDash(t *testing.T) {
	for i := 0; i < 20000; i++ {
		for _, s := range []string{NewID(), NewSecret()} {
			if strings.HasPrefix(s, "-") {
				t.Fatalf("%q starts with -", s)
			}
		}
	}
	// The format is unchanged: 16 (or 32) bytes of base64url without padding.
	id, secret := NewID(), NewSecret()
	if b, err := base64.RawURLEncoding.DecodeString(id); err != nil || len(b) != 16 || len(id) != 22 {
		t.Errorf("id %q: %d bytes, %v", id, len(b), err)
	}
	if b, err := base64.RawURLEncoding.DecodeString(secret); err != nil || len(b) != 32 {
		t.Errorf("secret %q: %d bytes, %v", secret, len(b), err)
	}
}
