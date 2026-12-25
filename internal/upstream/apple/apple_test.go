package apple

import (
	"net/http"
	"strings"
	"testing"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/upstream"
)

// The server asks for these optional parts by type.
var (
	_ upstream.Provider   = (*Provider)(nil)
	_ upstream.FormPoster = (*Provider)(nil)
	_ upstream.Revoker    = (*Provider)(nil)
)

func TestLoginURL(t *testing.T) {
	p := New(&config.Upstream{ClientID: "com.example.web", Scopes: []string{"name", "email"}}, "https://id.example.com/callback/apple", &http.Client{}, "")
	u := p.LoginURL(upstream.Request{State: "s", Nonce: "n", Verifier: "v", Ask: upstream.AskFreshTime})
	if !strings.HasPrefix(u, Issuer+"/auth/authorize?") || !strings.Contains(u, "scope=name%20email") || !strings.Contains(u, "response_mode=form_post") {
		t.Errorf("login URL %s", u)
	}
	for _, undocumented := range []string{"code_challenge", "prompt", "max_age"} {
		if strings.Contains(u, undocumented) {
			t.Errorf("%s sent to Apple: %s", undocumented, u)
		}
	}
}

func TestDisplayName(t *testing.T) {
	for in, want := range map[string]string{
		`{"name":{"firstName":"Ada","lastName":"Lovelace"}}`:   "Ada Lovelace",
		`{"name":{"firstName":" Ada\n\u0000 ","lastName":""}}`: "Ada",
		`{"name":{"firstName":"<b>x</b>"}}`:                    "<b>x</b>", // shown as text, like any name
		`{"email":"a@example.com"}`:                            "",
		`not json`:                                             "",
		``:                                                     "",
		`{"name":{"firstName":"` + strings.Repeat("a", 200) + `"}}`: "",
	} {
		if got := displayName(in); got != want {
			t.Errorf("%.60s: %q, want %q", in, got, want)
		}
	}
}

func TestBooleans(t *testing.T) {
	got := string(booleans([]byte(`{"email_verified":"true","is_private_email":"false","sub":"true"}`)))
	if got != `{"email_verified":true,"is_private_email":false,"sub":"true"}` {
		t.Errorf("claims %s", got)
	}
}
