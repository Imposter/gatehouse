package dpop

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

type testClaims struct {
	JTI   string `json:"jti,omitempty"`
	HTM   string `json:"htm,omitempty"`
	HTU   string `json:"htu,omitempty"`
	IAT   int64  `json:"iat,omitempty"`
	ATH   string `json:"ath,omitempty"`
	Nonce string `json:"nonce,omitempty"`
}

func ecKey(t *testing.T) *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func sign(t *testing.T, alg jose.SignatureAlgorithm, key any, typ string, c testClaims) string {
	t.Helper()
	opts := (&jose.SignerOptions{EmbedJWK: true}).WithType(jose.ContentType(typ))
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, opts)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := jwt.Signed(s).Claims(c).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

const tokenURL = "https://id.example.com/realms/acme/token"

func good() testClaims {
	return testClaims{JTI: "j1", HTM: "POST", HTU: tokenURL, IAT: time.Now().Unix()}
}

func TestCheck(t *testing.T) {
	k := ecKey(t)
	p, err := Check(sign(t, jose.ES256, k, Typ, good()), Options{Method: "POST", URL: tokenURL})
	if err != nil {
		t.Fatal(err)
	}
	want, _ := Thumbprint(jose.JSONWebKey{Key: &k.PublicKey})
	if p.JKT != want || p.JTI != "j1" || !ValidJKT(p.JKT) {
		t.Errorf("proof %+v", p)
	}
	// Spellings of the same URL match; the query and fragment don't count.
	for _, u := range []string{"HTTPS://ID.example.com:443/realms/acme/token", tokenURL + "?x=1", tokenURL + "#f"} {
		c := good()
		c.HTU = u
		if _, err := Check(sign(t, jose.ES256, k, Typ, c), Options{Method: "POST", URL: tokenURL}); err != nil {
			t.Errorf("htu %s: %v", u, err)
		}
	}
	// The hand-signed proofs of TestCheckRefuses are good unless edited.
	if _, err := Check(withHeader(t, k, func(map[string]json.RawMessage) {}), Options{Method: "POST", URL: tokenURL}); err != nil {
		t.Errorf("hand-signed proof: %v", err)
	}
	// ath at a resource.
	c := good()
	c.ATH = TokenHash("tok")
	if _, err := Check(sign(t, jose.ES256, k, Typ, c), Options{Method: "POST", URL: tokenURL, AccessToken: "tok"}); err != nil {
		t.Error(err)
	}
}

func TestCheckRefuses(t *testing.T) {
	k := ecKey(t)
	now := time.Now()
	with := func(f func(*testClaims)) string {
		c := good()
		f(&c)
		return sign(t, jose.ES256, k, Typ, c)
	}
	weak, _ := rsa.GenerateKey(rand.Reader, 1024)
	hs, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: []byte("0123456789abcdef0123456789abcdef")}, (&jose.SignerOptions{}).WithType(Typ))
	hsTok, _ := jwt.Signed(hs).Claims(good()).Serialize()
	cases := map[string]struct {
		proof string
		opts  Options
	}{
		"wrong typ":       {sign(t, jose.ES256, k, "JWT", good()), Options{}},
		"htm":             {with(func(c *testClaims) { c.HTM = "GET" }), Options{}},
		"htu path":        {with(func(c *testClaims) { c.HTU = "https://id.example.com/token" }), Options{}},
		"htu host":        {with(func(c *testClaims) { c.HTU = "https://evil.example.com/realms/acme/token" }), Options{}},
		"htu scheme":      {with(func(c *testClaims) { c.HTU = "http://id.example.com/realms/acme/token" }), Options{}},
		"no jti":          {with(func(c *testClaims) { c.JTI = "" }), Options{}},
		"long jti":        {with(func(c *testClaims) { c.JTI = strings.Repeat("j", 300) }), Options{}},
		"no iat":          {with(func(c *testClaims) { c.IAT = 0 }), Options{}},
		"old":             {with(func(c *testClaims) { c.IAT = now.Add(-10 * time.Minute).Unix() }), Options{}},
		"future":          {with(func(c *testClaims) { c.IAT = now.Add(5 * time.Minute).Unix() }), Options{}},
		"ath missing":     {sign(t, jose.ES256, k, Typ, good()), Options{AccessToken: "tok"}},
		"ath wrong":       {with(func(c *testClaims) { c.ATH = TokenHash("other") }), Options{AccessToken: "tok"}},
		"HS256":           {hsTok, Options{}},
		"weak RSA":        {sign(t, jose.RS256, weak, Typ, good()), Options{}},
		"not a JWT":       {"abc", Options{}},
		"private jwk":     {privateJWK(t, k), Options{}},
		"no jwk":          {noJWK(t, k), Options{}},
		"another key":     {otherKey(t, k), Options{}},
		"max age shorter": {with(func(c *testClaims) { c.IAT = now.Add(-2 * time.Minute).Unix() }), Options{MaxAge: time.Minute}},
	}
	for name, c := range cases {
		c.opts.Method, c.opts.URL = "POST", tokenURL
		if _, err := Check(c.proof, c.opts); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// privateJWK is a proof whose jwk header holds the private key too.
func privateJWK(t *testing.T, k *ecdsa.PrivateKey) string {
	return withHeader(t, k, func(h map[string]json.RawMessage) {
		raw, _ := json.Marshal(jose.JSONWebKey{Key: k})
		h["jwk"] = raw
	})
}

func noJWK(t *testing.T, k *ecdsa.PrivateKey) string {
	return withHeader(t, k, func(h map[string]json.RawMessage) { delete(h, "jwk") })
}

// otherKey is a proof signed by k but naming another key.
func otherKey(t *testing.T, k *ecdsa.PrivateKey) string {
	o := ecKey(t)
	return withHeader(t, k, func(h map[string]json.RawMessage) {
		raw, _ := json.Marshal(jose.JSONWebKey{Key: &o.PublicKey})
		h["jwk"] = raw
	})
}

// withHeader re-signs a good proof with an edited protected header (a map: tests edit
// arbitrary header members).
func withHeader(t *testing.T, k *ecdsa.PrivateKey, edit func(map[string]json.RawMessage)) string {
	t.Helper()
	parts := strings.Split(sign(t, jose.ES256, k, Typ, good()), ".")
	hraw, _ := base64.RawURLEncoding.DecodeString(parts[0])
	var h map[string]json.RawMessage
	json.Unmarshal(hraw, &h)
	edit(h)
	hraw, _ = json.Marshal(h)
	// Signed by hand: go-jose would build its own header.
	input := base64.RawURLEncoding.EncodeToString(hraw) + "." + parts[1]
	sum := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, k, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestNormalizeURL(t *testing.T) {
	for in, want := range map[string]string{
		"https://A.example.com":           "https://a.example.com/",
		"http://localhost:80/x":           "http://localhost/x",
		"https://h:8443/p?q#f":            "https://h:8443/p",
		"https://[::1]:443/t":             "https://[::1]/t",
		"HTTPS://h/A%2Fb":                 "https://h/A%2Fb",
		"https://id.example.com/r/token/": "https://id.example.com/r/token/",
	} {
		if got, err := NormalizeURL(in); err != nil || got != want {
			t.Errorf("%s: %q %v, want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"/token", "ftp://h/x", "https://u@h/x", "https:///x"} {
		if _, err := NormalizeURL(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}
