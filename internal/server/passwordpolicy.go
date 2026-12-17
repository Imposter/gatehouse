package server

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha1"
	_ "embed"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"github.com/Imposter/gatehouse/internal/config"
)

// The password policy for new passwords, after NIST SP 800-63B rev. 4 §3.1.1.2: at least
// passwords.min_length characters, at most max_length, not a commonly used password, not
// built from words that come with the account (its email, name, the realm, the service),
// and (when enabled) not one known from breaches. No composition rules unless configured.

// The answers a refused password gets, each with its own explanation in the UI.
const (
	pwTooShort    = "weak_password"     // shorter than min_length, or longer than max_length
	pwClasses     = "password_classes"  // fewer character classes than require_classes
	pwCommon      = "common_password"   // on the common password list, or one character repeated
	pwContext     = "context_password"  // little more than the email, name, realm or service
	pwBreached    = "breached_password" // known from data breaches
	pwUnavailable = "breach_check_unavailable"
)

// commonPasswordsGz is the bundled list of common passwords: the 10,000 most frequent of
// at least 8 characters (shorter ones fail the minimum length anyway), lowercased, from the
// zxcvbn password frequency list (MIT licence, Dan Wheeler and Dropbox, Inc.).
//
//go:embed passwords/common.txt.gz
var commonPasswordsGz []byte

var commonPasswords = sync.OnceValue(func() map[string]struct{} {
	out := map[string]struct{}{}
	zr, err := gzip.NewReader(bytes.NewReader(commonPasswordsGz))
	if err != nil {
		panic("bundled password list: " + err.Error())
	}
	sc := bufio.NewScanner(zr)
	for sc.Scan() {
		if w := sc.Text(); w != "" {
			out[w] = struct{}{}
		}
	}
	return out
})

// passwordOwner is what a new password is checked against besides the lists.
type passwordOwner struct {
	Email, Name string
}

// normPassword is the form passwords are compared in (not hashed in: stored hashes stay
// what they were): Unicode compatibility-normalised and lowercased.
func normPassword(pw string) string {
	return strings.ToLower(norm.NFKC.String(pw))
}

// checkNewPassword returns why a new password is refused, or "" when it is acceptable.
func (s *Server) checkNewPassword(ctx context.Context, pw string, who passwordOwner) string {
	p := &s.cfg().Passwords
	n := utf8.RuneCountInString(pw)
	if !utf8.ValidString(pw) || n < p.MinLength || n > p.MaxLength {
		return pwTooShort
	}
	if p.RequireClasses > 0 && charClasses(pw) < p.RequireClasses {
		return pwClasses
	}
	lower := normPassword(pw)
	if first, _ := utf8.DecodeRuneInString(lower); strings.Trim(lower, string(first)) == "" { // "aaaaaaaaaaaa"
		return pwCommon
	}
	if p.UseCommonList() {
		list := commonPasswords()
		_, plain := list[lower]
		// "Baseball2024!" is "baseball" with the usual decoration.
		_, decorated := list[strings.TrimFunc(lower, func(r rune) bool { return !unicode.IsLetter(r) })]
		if plain || decorated {
			return pwCommon
		}
	}
	if words := s.contextWords(who); len(words) > 0 {
		// A context word may appear, but the rest must still be a whole password.
		rest := lower
		for _, w := range words {
			rest = strings.ReplaceAll(rest, w, "")
		}
		if utf8.RuneCountInString(rest) < p.MinLength {
			return pwContext
		}
	}
	if p.BreachCheck.Enabled {
		found, err := s.breached(ctx, pw)
		switch {
		case err != nil && p.BreachCheck.BreachFailOpen():
			s.log.Warn("password breach check unavailable; the password was accepted (fail_open)", "err", err)
		case err != nil:
			s.log.Warn("password breach check unavailable; the password was refused", "err", err)
			return pwUnavailable
		case found:
			return pwBreached
		}
	}
	return ""
}

// charClasses counts which of lowercase, uppercase, digits and anything else pw uses.
func charClasses(pw string) int {
	var lower, upper, digit, other bool
	for _, r := range pw {
		switch {
		case unicode.IsLower(r):
			lower = true
		case unicode.IsUpper(r):
			upper = true
		case unicode.IsDigit(r):
			digit = true
		default:
			other = true
		}
	}
	n := 0
	for _, b := range []bool{lower, upper, digit, other} {
		if b {
			n++
		}
	}
	return n
}

// contextWords are the words a password may not be little more than: the account's email
// address and its parts, the account's name, the realm, the issuer's host name labels and
// the service's own name, and passwords.deny_words. Words under four characters are left
// out: they'd refuse too much and protect little.
func (s *Server) contextWords(who passwordOwner) []string {
	var words []string
	add := func(ws ...string) {
		for _, w := range ws {
			if w = normPassword(strings.TrimSpace(w)); utf8.RuneCountInString(w) >= 4 {
				words = append(words, w)
			}
		}
	}
	p := &s.cfg().Passwords
	add(p.DenyWords...)
	if p.UseContextWords() {
		split := func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }
		if e := who.Email; e != "" {
			add(e)
			local, domain, _ := strings.Cut(e, "@")
			add(local)
			add(strings.FieldsFunc(local, split)...)
			add(strings.FieldsFunc(domain, split)...)
		}
		add(who.Name)
		add(strings.FieldsFunc(who.Name, split)...)
		add(s.cfg().RealmID(), "gatehouse")
		if host := s.cfg().Issuer; host != "" {
			h := strings.TrimPrefix(strings.TrimPrefix(host, "https://"), "http://")
			h, _, _ = strings.Cut(h, "/")
			add(strings.FieldsFunc(h, split)...)
		}
	}
	// Longest first, so "example" goes before "exam" would.
	for i := 1; i < len(words); i++ {
		for j := i; j > 0 && len(words[j]) > len(words[j-1]); j-- {
			words[j], words[j-1] = words[j-1], words[j]
		}
	}
	return words
}

// defaultPwnedURL is the Have I Been Pwned range API; the hash prefix is appended.
const defaultPwnedURL = "https://api.pwnedpasswords.com/range/"

var errPwned = errors.New("unexpected answer from the breach API")

// breached asks the range API whether pw is known from breaches, at least min_count times.
// Only the first five hex digits of its SHA-1 are sent; the answer lists every suffix with
// that prefix (padded with fake ones, which have a count of 0), and the match is made here.
func (s *Server) breached(ctx context.Context, pw string) (bool, error) {
	bc := &s.cfg().Passwords.BreachCheck
	sum := sha1.Sum([]byte(pw))
	h := strings.ToUpper(hex.EncodeToString(sum[:]))
	prefix, suffix := h[:5], h[5:]
	ctx, cancel := context.WithTimeout(ctx, bc.Timeout.D())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.pwnedURL+prefix, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Add-Padding", "true")
	req.Header.Set("User-Agent", "Gatehouse")
	res, err := s.pwnedHTTP.Do(req)
	if err != nil {
		return false, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return false, errPwned
	}
	sc := bufio.NewScanner(io.LimitReader(res.Body, 4<<20))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		got, count, ok := strings.Cut(line, ":")
		if !ok || len(got) != len(suffix) {
			continue
		}
		if strings.EqualFold(got, suffix) {
			n, err := strconv.Atoi(strings.TrimSpace(count))
			if err != nil {
				return false, errPwned
			}
			return n >= bc.MinCount, nil
		}
	}
	return false, sc.Err()
}

// passwordPolicy is the policy the UI shows next to a new-password field.
type passwordPolicy struct {
	MinLength      int  `json:"min_length"`
	MaxLength      int  `json:"max_length"`
	RequireClasses int  `json:"require_classes,omitempty"`
	BreachCheck    bool `json:"breach_check,omitempty"`
}

func policyOf(c *config.Config) passwordPolicy {
	p := &c.Passwords
	return passwordPolicy{MinLength: p.MinLength, MaxLength: p.MaxLength, RequireClasses: p.RequireClasses, BreachCheck: p.BreachCheck.Enabled}
}

// refusePassword answers a request whose new password the policy refused.
func refusePassword(w http.ResponseWriter, code string) {
	status := http.StatusBadRequest
	if code == pwUnavailable {
		status = http.StatusServiceUnavailable
	}
	writeJSON(w, status, apiError{Error: code})
}
