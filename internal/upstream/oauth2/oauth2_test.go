package oauth2

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/upstream"
)

func TestUserinfoDoc(t *testing.T) {
	var d userinfoDoc
	dec := json.NewDecoder(strings.NewReader(`{"id": 12345678901234567890, "s": " x ", "n": {"a": {"b": "deep"}}, "t": true, "f": "false", "neg": -3, "e": 1e3}`))
	dec.UseNumber()
	if err := dec.Decode(&d.v); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{"id": "12345678901234567890", "neg": "-3", "s": "x"} {
		if got, ok := d.id(path); !ok || got != want {
			t.Errorf("id(%s) = %q %v", path, got, ok)
		}
	}
	for _, path := range []string{"e", "t", "n", "missing", "n.a"} {
		if got, ok := d.id(path); ok {
			t.Errorf("id(%s) = %q, want none", path, got)
		}
	}
	if d.str("n.a.b") != "deep" || d.str("n.a.b.c") != "" || d.str("id") != "" {
		t.Error("str")
	}
	if !upstream.Truth(d.at("t")) || upstream.Truth(d.at("f")) || upstream.Truth(d.at("s")) || upstream.Truth(d.at("missing")) {
		t.Error("Truth")
	}
	if discordAvatar("1", "a_0123456789abcdef0123456789abcdef") == "" || discordAvatar("1", "../x") != "" {
		t.Error("discordAvatar")
	}
}

// The provider's endpoints can't redirect the code, the secret or the access token to
// plain http.
func TestRedirectPolicy(t *testing.T) {
	p := New(&config.Upstream{ID: "gh", Type: config.UpstreamOAuth2}, "https://id.example.com/callback/gh", &http.Client{})
	for target, ok := range map[string]bool{"https://api.example.com/x": true, "http://127.0.0.1:9/x": true, "http://api.example.com/x": false} {
		req, _ := http.NewRequest("GET", target, nil)
		if err := p.http.CheckRedirect(req, nil); (err == nil) != ok {
			t.Errorf("redirect to %s: %v", target, err)
		}
	}
}
