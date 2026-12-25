package ldapdir

import (
	"strings"
	"testing"

	"github.com/Imposter/gatehouse/internal/store"
)

func TestStableID(t *testing.T) {
	// objectGUID {6f9619ff-8b86-d011-b42d-00c04fc964ff} as AD stores it.
	raw := []byte{0xff, 0x19, 0x96, 0x6f, 0x86, 0x8b, 0x11, 0xd0, 0xb4, 0x2d, 0x00, 0xc0, 0x4f, 0xc9, 0x64, 0xff}
	if got := stableID(raw, true); got != "6f9619ff-8b86-d011-b42d-00c04fc964ff" {
		t.Errorf("objectGUID %s", got)
	}
	if got := stableID([]byte("8A6F0D0E-1111"), false); got != "8a6f0d0e-1111" {
		t.Errorf("entryUUID %s", got)
	}
	if got := stableID([]byte{0, 1, 2}, false); got != "000102" {
		t.Errorf("binary %s", got)
	}
	if _, err := cleanUsername(strings.Repeat("a", 300)); err == nil {
		t.Error("long username accepted")
	}
	_ = store.ErrNotFound
}
