// Package password hashes passwords, and decides which new ones are good enough.
package password

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"

	"github.com/Imposter/gatehouse/internal/clientnet"
)

// Argon2id with OWASP's recommended parameters (19 MiB, 2 passes). At most Slots hashes run
// at once, so a burst of logins can't exhaust memory.
const (
	argonMemory  = 19 * 1024
	argonTime    = 2
	argonThreads = 1
	argonKeyLen  = 32
)

// Slots is how many hashes run at once.
const Slots = 4

var hashSlots = make(chan struct{}, Slots)

// ErrBusy means every hash slot stayed taken for hashWait, or the client went away.
var ErrBusy = errors.New("busy")

var hashWait = 3 * time.Second // (longer in race-detector builds, see race.go)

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

// Acquire takes a hash slot for the client at ip. Only the hash itself holds one (the request has been read
// by then), so slow clients can't hold slots; a waiter gives up after hashWait or when its
// request ends.
func Acquire(ctx context.Context, ip string) (release func(), err error) {
	t := time.NewTimer(hashWait)
	defer t.Stop()
	if a, err := netip.ParseAddr(ip); err != nil || a.Unmap().IsLoopback() {
		select {
		case hashSlots <- struct{}{}:
			return func() { <-hashSlots }, nil
		case <-ctx.Done():
		case <-t.C:
		}
		return nil, ErrBusy
	}
	src := clientnet.Source(ip)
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
		return nil, ErrBusy
	case <-t.C:
		done(false)
		return nil, ErrBusy
	}
	select {
	case hashSlots <- struct{}{}:
		return func() { <-hashSlots; done(true) }, nil
	case <-ctx.Done():
	case <-t.C:
	}
	done(true)
	return nil, ErrBusy
}

// Hash hashes a password for the client at ip. ErrBusy when no hash slot came free.
func Hash(ctx context.Context, ip, pw string) (string, error) {
	release, err := Acquire(ctx, ip)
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

// DummyHash is checked against when an account doesn't exist, so a wrong email takes as
// long as a wrong password.
var DummyHash, _ = Hash(context.Background(), "", "gatehouse-timing-equaliser")

// Matches reports whether pw is the password, for a caller that holds a hash slot
// (Acquire). Handlers that count a guess take the slot first, so being turned away for lack of one never counts
// as a wrong password.
func Matches(encoded, pw string) bool {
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
