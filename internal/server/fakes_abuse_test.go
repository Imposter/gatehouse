package server

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Imposter/gatehouse/internal/captcha"
)

// fakePwned is the Have I Been Pwned range API: GET /range/{prefix} lists the suffixes of
// the breached passwords with that SHA-1 prefix, padded with fake ones counted 0.
type fakePwned struct {
	srv      *httptest.Server
	mu       sync.Mutex
	counts   map[string]int // full upper-case SHA-1 -> breach count
	prefixes []string       // the prefixes asked for
	padding  []bool         // whether each request asked for padding
	down     bool
}

func newFakePwned(t *testing.T) *fakePwned {
	f := &fakePwned{counts: map[string]int{}}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		prefix, ok := strings.CutPrefix(r.URL.Path, "/range/")
		f.prefixes = append(f.prefixes, prefix)
		f.padding = append(f.padding, r.Header.Get("Add-Padding") == "true")
		if f.down || !ok || len(prefix) != 5 {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		for h, n := range f.counts {
			if strings.HasPrefix(h, prefix) {
				fmt.Fprintf(w, "%s:%d\r\n", h[5:], n)
			}
		}
		fmt.Fprintf(w, "%s:0\r\n", strings.Repeat("0", 35)) // padding
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakePwned) add(pw string, n int) {
	sum := sha1.Sum([]byte(pw))
	f.mu.Lock()
	f.counts[strings.ToUpper(hex.EncodeToString(sum[:]))] = n
	f.mu.Unlock()
}

func (f *fakePwned) setDown(down bool) { f.mu.Lock(); f.down = down; f.mu.Unlock() }

// fakeCaptcha is a captcha provider's siteverify endpoint. A token is issued for the answer
// the provider should give about it; each works once unless reuse is set.
type fakeCaptcha struct {
	srv     *httptest.Server
	mu      sync.Mutex
	answers map[string]captcha.Response
	used    map[string]bool
	secrets []string // the secret each siteverify call carried
	reuse   bool     // accept a token again (to test Gatehouse's own replay check)
	down    bool
	n       int
}

func newFakeCaptcha(t *testing.T) *fakeCaptcha {
	f := &fakeCaptcha{answers: map[string]captcha.Response{}, used: map[string]bool{}}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		f.mu.Lock()
		defer f.mu.Unlock()
		f.secrets = append(f.secrets, r.PostForm.Get("secret"))
		if f.down || r.Method != http.MethodPost || r.URL.Path != "/siteverify" {
			http.Error(w, "unavailable", http.StatusBadGateway)
			return
		}
		tok := r.PostForm.Get("response")
		a, ok := f.answers[tok]
		switch {
		case !ok:
			a = captcha.Response{ErrorCodes: []string{"invalid-input-response"}}
		case f.used[tok] && !f.reuse:
			a = captcha.Response{ErrorCodes: []string{"timeout-or-duplicate"}}
		}
		f.used[tok] = true
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(a)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

// issue returns a token the provider vouches for: solved on localhost just now, for the
// action, with any changes from edit.
func (f *fakeCaptcha) issue(action, cdata string, edit ...func(*captcha.Response)) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n++
	tok := fmt.Sprintf("token-%d", f.n)
	a := captcha.Response{Success: true, ChallengeTS: time.Now().UTC().Format(time.RFC3339), Hostname: "localhost", Action: action, CData: cdata}
	for _, e := range edit {
		e(&a)
	}
	f.answers[tok] = a
	return tok
}

func (f *fakeCaptcha) setDown(down bool) { f.mu.Lock(); f.down = down; f.mu.Unlock() }
