package appattest

import (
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
}

// Revoked reports whether the list has any of the serial numbers. An entry may be REVOKED or
// SUSPENDED: neither is to be trusted now.
func (l *StatusList) Revoked(ctx context.Context, serials []string) (bool, error) {
	l.mu.Lock() // one fetch at a time; the others wait for it
	defer l.mu.Unlock()
	now := time.Now()
	if now.Sub(l.fetchedAt) > statusFresh && now.Sub(l.triedAt) > statusRetry {
		l.triedAt = now
		// The fetch is for everyone who waits: it must not end with this request.
		entries, err := l.fetch(context.WithoutCancel(ctx))
		if err == nil {
			l.entries, l.fetchedAt = entries, now
		} else if now.Sub(l.fetchedAt) > statusUsable {
			return false, fmt.Errorf("fetching Google's attestation status list: %w", err)
		}
	}
	if l.entries == nil || now.Sub(l.fetchedAt) > statusUsable {
		return false, errors.New("no recent copy of Google's attestation status list")
	}
	for _, s := range serials {
		if l.entries[s] {
			return true, nil
		}
	}
	return false, nil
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
