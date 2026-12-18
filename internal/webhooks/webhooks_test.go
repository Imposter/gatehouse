package webhooks

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Imposter/gatehouse/internal/config"
)

// The Standard Webhooks reference test vector. Its key is published with the spec, and is no
// secret; the prefix is added here so that secret scanners don't take the line for a live one.
func TestSignMatchesTheReference(t *testing.T) {
	const referenceKey = "MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"
	key, err := config.ParseWebhookSecret("whsec_" + referenceKey)
	if err != nil {
		t.Fatal(err)
	}
	got := Sign([][]byte{key}, "msg_p5jXN8AQM9LWM0D4loKWxJek", 1614265330, []byte(`{"test": 2432232314}`))
	if want := "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE="; got != want {
		t.Fatalf("signature %s, want %s", got, want)
	}
}

func TestVerify(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	other := []byte("fedcba9876543210fedcba9876543210")
	now := time.Unix(1_700_000_000, 0)
	ts := strconv.FormatInt(now.Unix(), 10)
	body := []byte(`{"type":"user.created"}`)
	sig := Sign([][]byte{key}, "msg_1", now.Unix(), body)
	if err := Verify(key, "msg_1", ts, sig, body, now); err != nil {
		t.Fatalf("own signature: %v", err)
	}
	// Both signatures of a rotation verify, with either key.
	both := Sign([][]byte{other, key}, "msg_1", now.Unix(), body)
	for _, k := range [][]byte{key, other} {
		if err := Verify(k, "msg_1", ts, both, body, now); err != nil {
			t.Errorf("rotation signature: %v", err)
		}
	}
	for name, c := range map[string]struct {
		key         []byte
		id, ts, sig string
		body        string
		now         time.Time
	}{
		"tampered body":    {key, "msg_1", ts, sig, `{"type":"user.deleted"}`, now},
		"other message id": {key, "msg_2", ts, sig, string(body), now},
		"other key":        {other, "msg_1", ts, sig, string(body), now},
		"old timestamp":    {key, "msg_1", ts, sig, string(body), now.Add(Tolerance + time.Second)},
		"future timestamp": {key, "msg_1", ts, sig, string(body), now.Add(-Tolerance - time.Second)},
		"bad timestamp":    {key, "msg_1", "x", sig, string(body), now},
		"other version":    {key, "msg_1", ts, "v2," + sig[3:], string(body), now},
		"no signature":     {key, "msg_1", ts, "", string(body), now},
	} {
		if err := Verify(c.key, c.id, c.ts, c.sig, []byte(c.body), c.now); err == nil {
			t.Errorf("%s: verified", name)
		}
	}
}

// Every audit event maps to a known event type, and every event type has a source.
func TestEventMapping(t *testing.T) {
	sourced := map[string]bool{TestEvent: true}
	for audit, typ := range eventTypes {
		if !slices.Contains(config.WebhookEventTypes, typ) {
			t.Errorf("%s maps to unknown type %s", audit, typ)
		}
		sourced[typ] = true
	}
	for _, typ := range config.WebhookEventTypes {
		if !sourced[typ] {
			t.Errorf("no audit event is %s", typ)
		}
	}
	for audit, want := range map[string]string{"signup": "user.created", "login": "login.succeeded", "login_failed": "login.failed",
		"account_deleted": "user.deleted", "grant_revoked": "grant.revoked", "mfa_added": "mfa.enrolled", "logout": "session.ended",
		"backchannel_logout_delivered": "", "token_refreshed": ""} {
		if got := EventType(audit); got != want {
			t.Errorf("%s: %q, want %q", audit, got, want)
		}
	}
}

// Every audit event the code writes is either sent (mapped to a type) or listed in notSent:
// a new audit event must be placed in one or the other.
func TestEveryAuditEventPlaced(t *testing.T) {
	re := regexp.MustCompile(`(?:Event|reuseEvent): *"([a-z_]+)"|event :?= "([a-z_]+)"|adminAudit\(st, *"([a-z_]+)"`)
	found := map[string]bool{}
	for _, dir := range []string{"../server", "../../cmd/gatehouse"} {
		files, _ := filepath.Glob(filepath.Join(dir, "*.go"))
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range re.FindAllStringSubmatch(string(b), -1) {
				// A prefix ("user_"+sub+"d", in the CLI) names events found elsewhere.
				if ev := m[1] + m[2] + m[3]; !strings.HasSuffix(ev, "_") {
					found[ev] = true
				}
			}
		}
	}
	if len(found) < 50 {
		t.Fatalf("found only %d audit events", len(found))
	}
	for ev := range found {
		if EventType(ev) == "" && !slices.Contains(notSent, ev) {
			t.Errorf("audit event %s is neither mapped to a webhook event type nor listed in notSent", ev)
		}
	}
	for _, ev := range notSent {
		if EventType(ev) != "" {
			t.Errorf("%s is both mapped and not sent", ev)
		}
	}
}
