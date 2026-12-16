package server

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// Argon2id with OWASP's recommended parameters (19 MiB, 2 passes). At most four hashes run
// at once, so a burst of logins can't exhaust memory.
const (
	argonMemory  = 19 * 1024
	argonTime    = 2
	argonThreads = 1
	argonKeyLen  = 32
)

var hashSlots = make(chan struct{}, 4)

// errBusy means every hash slot stayed taken for hashWait, or the client went away.
var errBusy = errors.New("busy")

var hashWait = 3 * time.Second // (longer in race-detector test builds, see race_test.go)

// One network can hold at most hashPerSource of the slots, waiting or hashing, so it can't
// crowd everyone else out. Loopback (and an unknown address) is exempt: there it's a local
// proxy speaking for every client, or the CLI.
const hashPerSource = 2

type sourceSem struct {
	ch   chan struct{}
	refs int
}

var (
	hashMu      sync.Mutex
	hashSources = map[string]*sourceSem{}
)

// acquireHash takes a hash slot. Only the hash itself holds one (the request has been read
// by then), so slow clients can't hold slots; a waiter gives up after hashWait or when its
// request ends.
func acquireHash(ctx context.Context) (release func(), err error) {
	t := time.NewTimer(hashWait)
	defer t.Stop()
	ip := ipFrom(ctx)
	if a, err := netip.ParseAddr(ip); err != nil || a.Unmap().IsLoopback() {
		select {
		case hashSlots <- struct{}{}:
			return func() { <-hashSlots }, nil
		case <-ctx.Done():
		case <-t.C:
		}
		return nil, errBusy
	}
	src := sourceKey(ip)
	hashMu.Lock()
	sem := hashSources[src]
	if sem == nil {
		sem = &sourceSem{ch: make(chan struct{}, hashPerSource)}
		hashSources[src] = sem
	}
	sem.refs++
	hashMu.Unlock()
	done := func(held bool) {
		if held {
			<-sem.ch
		}
		hashMu.Lock()
		if sem.refs--; sem.refs == 0 {
			delete(hashSources, src)
		}
		hashMu.Unlock()
	}
	select {
	case sem.ch <- struct{}{}:
	case <-ctx.Done():
		done(false)
		return nil, errBusy
	case <-t.C:
		done(false)
		return nil, errBusy
	}
	select {
	case hashSlots <- struct{}{}:
		return func() { <-hashSlots; done(true) }, nil
	case <-ctx.Done():
	case <-t.C:
	}
	done(true)
	return nil, errBusy
}

func hashPassword(ctx context.Context, pw string) (string, error) {
	release, err := acquireHash(ctx)
	if err != nil {
		return "", err
	}
	defer release()
	salt := make([]byte, 16)
	rand.Read(salt)
	key := argon2.IDKey([]byte(pw), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

// dummyHash is checked against when an account doesn't exist, so a wrong email takes as
// long as a wrong password.
var dummyHash, _ = hashPassword(context.Background(), "gatehouse-timing-equaliser")

// checkPassword reports whether pw matches; errBusy when no hash slot came free.
func checkPassword(ctx context.Context, encoded, pw string) (bool, error) {
	release, err := acquireHash(ctx)
	if err != nil {
		return false, err
	}
	defer release()
	return checkPasswordHeld(encoded, pw), nil
}

// checkPasswordHeld is checkPassword for a caller that already holds a hash slot. Handlers
// that count a guess take the slot first, so being turned away for lack of one never counts
// as a wrong password.
func checkPasswordHeld(encoded, pw string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	var m, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil || m > 256*1024 || t > 10 || p == 0 {
		return false
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(parts[4])
	want, err2 := base64.RawStdEncoding.DecodeString(parts[5])
	if err1 != nil || err2 != nil || len(want) == 0 {
		return false
	}
	got := argon2.IDKey([]byte(pw), salt, t, m, p, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}

// writeBusy answers a request that found no hash slot.
func writeBusy(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "5")
	writeJSON(w, http.StatusTooManyRequests, apiError{Error: "rate_limited"})
}

var errWeakPassword = errors.New("weak_password")

// checkPasswordPolicy follows NIST 800-63B: a minimum length, a generous maximum, no
// composition rules, and not the account's own email.
func (s *Server) checkPasswordPolicy(pw, email string) error {
	n := utf8.RuneCountInString(pw)
	if n < s.cfg.Local.PasswordMinLength || len(pw) > 512 {
		return errWeakPassword
	}
	lower := strings.ToLower(pw)
	if email != "" && (lower == strings.ToLower(email) || lower == strings.ToLower(strings.Split(email, "@")[0])) {
		return errWeakPassword
	}
	if strings.Count(pw, pw[:1]) == len(pw) { // "aaaaaaaaaaaa"
		return errWeakPassword
	}
	for _, common := range commonPasswords {
		if lower == common {
			return errWeakPassword
		}
	}
	return nil
}

var commonPasswords = []string{
	"password", "password1", "password123", "1234567890", "12345678910", "qwertyuiop", "1q2w3e4r5t",
	"iloveyou123", "letmein123", "administrator", "welcome123", "qwerty12345", "passw0rd123", "123456789a",
	"abcdefghij", "0987654321", "1111111111", "football123", "baseball123", "monkey12345", "dragon12345",
	"sunshine123", "princess123", "trustno1234", "changeme123", "gatehouse123",
}
