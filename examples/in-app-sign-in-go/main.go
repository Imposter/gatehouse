// A minimal app that signs someone in on its own screens (the terminal, here), without a
// browser: in-app sign-in (docs/in-app-sign-in.md), with the standard library only.
//
// The client needs in_app_sign_in: true. A real app keeps its DPoP key in the device's
// keystore, hides what is typed, and opens the system browser where this prints a URL.
//
//	GATEHOUSE_ISSUER=https://auth.example.com CLIENT_ID=example-app \
//	REDIRECT_URI=com.example.app:/callback go run ./examples/in-app-sign-in-go
package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"
)

func main() {
	a, err := newApp(os.Getenv("GATEHOUSE_ISSUER"), os.Getenv("CLIENT_ID"), os.Getenv("REDIRECT_URI"))
	if err != nil {
		log.Fatal(err)
	}
	in := bufio.NewScanner(os.Stdin)
	tok, err := a.signIn(func(question string) string {
		fmt.Print(question + ": ")
		in.Scan()
		return strings.TrimSpace(in.Text())
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Signed in: a %s token for %d seconds.\n", tok.TokenType, tok.ExpiresIn)
}

// app is the app on one device: its DPoP key, and the PKCE verifier of its sign-in.
type app struct {
	issuer, clientID, redirectURI string
	key                           *ecdsa.PrivateKey
	verifier                      string
	nonce                         string // the server's last DPoP nonce, if it uses them
}

func newApp(issuer, clientID, redirectURI string) (*app, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return &app{issuer: issuer, clientID: clientID, redirectURI: redirectURI, key: key, verifier: random()}, err
}

// answer is what the authorization challenge endpoint says.
type answer struct {
	Code        string   `json:"authorization_code"`
	Error       string   `json:"error"`
	Description string   `json:"error_description"`
	AuthSession string   `json:"auth_session"`
	RequestURI  string   `json:"request_uri"`
	Step        string   `json:"step"`
	Methods     []string `json:"methods"`
	Reason      string   `json:"reason"`
	CodeSent    string   `json:"code_sent"`
}

type tokens struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	Error        string `json:"error"`
	Description  string `json:"error_description"`
}

// signIn asks for what the server needs, one step at a time, until there is a code.
func (a *app) signIn(ask func(string) string) (*tokens, error) {
	sum := sha256.Sum256([]byte(a.verifier))
	form := url.Values{
		"client_id": {a.clientID}, "response_type": {"code"}, "scope": {"openid email"},
		"code_challenge": {b64(sum[:])}, "code_challenge_method": {"S256"},
	}
	if a.redirectURI != "" {
		form.Set("redirect_uri", a.redirectURI)
	}
	for {
		var out answer
		if err := a.post("/authorize-challenge", form, &out); err != nil {
			return nil, err
		}
		switch out.Error {
		case "":
			return a.redeem(out.Code)
		case "insufficient_authorization":
		case "redirect_to_web":
			if out.RequestURI == "" {
				return nil, fmt.Errorf("this sign-in needs the browser (%s)", out.Reason)
			}
			q := url.Values{"client_id": {a.clientID}, "request_uri": {out.RequestURI}}
			return nil, fmt.Errorf("continue in the browser (%s): %s/authorize?%s", out.Reason, a.issuer, q.Encode())
		default:
			return nil, fmt.Errorf("%s: %s", out.Error, out.Description)
		}
		if out.Reason != "" {
			fmt.Println("That didn't work:", out.Reason)
		}
		form = url.Values{"auth_session": {out.AuthSession}}
		if out.CodeSent != "" { // the same method again, with the code
			form.Set("auth_method", out.CodeSent)
			form.Set("otp", ask("The code we sent you"))
			continue
		}
		method := ""
		for !slices.Contains(out.Methods, method) {
			if method = ask("Sign in with (" + strings.Join(out.Methods, ", ") + ")"); method == "" {
				return nil, errors.New("cancelled")
			}
		}
		form.Set("auth_method", method)
		switch method {
		case "password":
			form.Set("username", ask("Email"))
			form.Set("password", ask("Password"))
		case "email_code":
			form.Set("username", ask("Email"))
		case "totp", "recovery":
			form.Set("otp", ask("Code"))
		case "passkey":
			return nil, errors.New("passkeys need the platform's passkey API, which a terminal doesn't have")
		}
	}
}

func (a *app) redeem(code string) (*tokens, error) {
	form := url.Values{"grant_type": {"authorization_code"}, "client_id": {a.clientID}, "code": {code}, "code_verifier": {a.verifier}}
	if a.redirectURI != "" {
		form.Set("redirect_uri", a.redirectURI)
	}
	var out tokens
	if err := a.post("/token", form, &out); err != nil {
		return nil, err
	}
	if out.Error != "" {
		return nil, fmt.Errorf("%s: %s", out.Error, out.Description)
	}
	return &out, nil
}

// post sends a form with a DPoP proof, and once more if the server wants its nonce in it.
func (a *app) post(path string, form url.Values, out any) error {
	for try := 0; ; try++ {
		req, err := http.NewRequest("POST", a.issuer+path, strings.NewReader(form.Encode()))
		if err != nil {
			return err
		}
		proof, err := a.proof("POST", a.issuer+path)
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("DPoP", proof)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			return err
		}
		var raw json.RawMessage
		err = json.NewDecoder(res.Body).Decode(&raw)
		res.Body.Close()
		if err != nil {
			return fmt.Errorf("%s: %s", path, res.Status)
		}
		if n := res.Header.Get("DPoP-Nonce"); n != "" {
			a.nonce = n
		}
		var e answer
		if json.Unmarshal(raw, &e); e.Error == "use_dpop_nonce" && try == 0 {
			continue
		}
		return json.Unmarshal(raw, out)
	}
}

type (
	jwk struct {
		Kty string `json:"kty"`
		Crv string `json:"crv"`
		X   string `json:"x"`
		Y   string `json:"y"`
	}
	proofHeader struct {
		Typ string `json:"typ"`
		Alg string `json:"alg"`
		JWK jwk    `json:"jwk"`
	}
	proofClaims struct {
		JTI   string `json:"jti"`
		HTM   string `json:"htm"`
		HTU   string `json:"htu"`
		IAT   int64  `json:"iat"`
		Nonce string `json:"nonce,omitempty"`
	}
)

// proof is a DPoP proof (RFC 9449 §4.2) for one request.
func (a *app) proof(method, u string) (string, error) {
	pub, err := a.key.PublicKey.Bytes() // 0x04, X, Y
	if err != nil {
		return "", err
	}
	h, _ := json.Marshal(proofHeader{Typ: "dpop+jwt", Alg: "ES256", JWK: jwk{Kty: "EC", Crv: "P-256", X: b64(pub[1:33]), Y: b64(pub[33:])}})
	c, _ := json.Marshal(proofClaims{JTI: random(), HTM: method, HTU: u, IAT: time.Now().Unix(), Nonce: a.nonce})
	signed := b64(h) + "." + b64(c)
	digest := sha256.Sum256([]byte(signed))
	r, s, err := ecdsa.Sign(rand.Reader, a.key, digest[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return signed + "." + b64(sig), nil
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func random() string {
	b := make([]byte, 32)
	rand.Read(b)
	return b64(b)
}
