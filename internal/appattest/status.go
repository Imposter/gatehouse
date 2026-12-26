package appattest

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

// AndroidStatusURL is Google's list of attestation keys that aren't to be trusted.
const AndroidStatusURL = "https://android.googleapis.com/attestation/status"

const (
	statusFresh    = 24 * time.Hour // the list's own max-age
	statusUsable   = 7 * 24 * time.Hour
	statusRetry    = time.Minute
	statusPatience = 2 * time.Second // how long a usable copy waits for a newer one
	statusMaxBytes = 16 << 20
)

// StatusList fetches and keeps Google's revocation list. A list up to a week old is used
// while a new one can't be fetched; after that nothing is decided (an error).
type StatusList struct {
	URL  string
	HTTP *http.Client

	mu        sync.Mutex
	entries   map[string]bool
	fetchedAt time.Time
	triedAt   time.Time
	fetching  chan struct{} // closed when the fetch under way ends; nil without one
	err       error         // the last fetch's
}

// Revoked reports whether the list has any of the serial numbers. An entry may be REVOKED or
// SUSPENDED: neither is to be trusted now.
func (l *StatusList) Revoked(ctx context.Context, serials []string) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now := time.Now(); now.Sub(l.fetchedAt) > statusFresh {
		if l.fetching == nil && now.Sub(l.triedAt) > statusRetry {
			// One fetch, for everyone who asks: it doesn't end with this request.
			l.triedAt, l.fetching = now, make(chan struct{})
			go l.refresh(context.WithoutCancel(ctx), l.fetching)
		}
		if l.fetching != nil {
			l.wait(ctx, now.Sub(l.fetchedAt) <= statusUsable)
		}
	}
	if l.entries == nil || time.Since(l.fetchedAt) > statusUsable {
		return false, fmt.Errorf("no recent copy of Google's attestation status list: %w", cmp.Or(l.err, ctx.Err(), errNoList))
	}
	for _, s := range serials {
		if l.entries[s] {
			return true, nil
		}
	}
	return false, nil
}

var errNoList = errors.New("not fetched")

// wait lets go of the lock until the fetch under way ends, or ctx does. With a usable copy at
// hand it doesn't wait long.
func (l *StatusList) wait(ctx context.Context, usable bool) {
	done := l.fetching
	l.mu.Unlock()
	defer l.mu.Lock()
	var enough <-chan time.Time
	if usable {
		enough = time.After(statusPatience)
	}
	select {
	case <-done:
	case <-ctx.Done():
	case <-enough:
	}
}

func (l *StatusList) refresh(ctx context.Context, done chan struct{}) {
	entries, err := l.fetch(ctx)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err = err; err == nil {
		l.entries, l.fetchedAt = entries, time.Now()
	}
	l.fetching = nil
	close(done)
}

// Forget drops the kept list, so the next question fetches one.
func (l *StatusList) Forget() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.entries, l.fetchedAt, l.triedAt = nil, time.Time{}, time.Time{}
}

func (l *StatusList) fetch(ctx context.Context) (map[string]bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, l.URL, nil)
	if err != nil {
		return nil, err
	}
	res, err := l.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, errors.New(res.Status)
	}
	var list struct {
		Entries map[string]json.RawMessage `json:"entries"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, statusMaxBytes)).Decode(&list); err != nil {
		return nil, err
	}
	if list.Entries == nil {
		return nil, errors.New("no entries in the list")
	}
	out := make(map[string]bool, len(list.Entries))
	for serial := range list.Entries {
		out[serial] = true
	}
	return out, nil
}
