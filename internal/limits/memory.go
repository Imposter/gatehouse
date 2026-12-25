// Package limits counts requests, messages and failures against limits: in memory, for one
// instance, or in Redis for several.
package limits

import (
	"sync"
	"time"
)

// Limiter is a per-IP token bucket: limit requests per minute, refilled continuously.
type Limiter struct {
	PerMinute float64
	mu        sync.Mutex
	buckets   map[string]*bucket
	lastSweep time.Time
}

type bucket struct {
	tokens float64
	last   time.Time
}

// NewLimiter allows perMinute requests a minute for each key (0: any number).
func NewLimiter(perMinute int) *Limiter {
	return &Limiter{PerMinute: float64(perMinute), buckets: map[string]*bucket{}, lastSweep: time.Now()}
}

// Allow uses one of the key's requests, if it has one left.
func (l *Limiter) Allow(key string) bool {
	if l.PerMinute <= 0 {
		return true
	}
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.lastSweep) > time.Minute {
		for k, b := range l.buckets {
			if now.Sub(b.last) > 2*time.Minute {
				delete(l.buckets, k)
			}
		}
		l.lastSweep = now
	}
	b, ok := l.buckets[key]
	if !ok {
		b = &bucket{tokens: l.PerMinute, last: now}
		l.buckets[key] = b
	}
	b.tokens = min(l.PerMinute, b.tokens+now.Sub(b.last).Minutes()*l.PerMinute)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// Exhausted reports whether key has no request left, without using one.
func (l *Limiter) Exhausted(key string) bool {
	if l.PerMinute <= 0 {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[key]
	if !ok {
		return false
	}
	return min(l.PerMinute, b.tokens+time.Since(b.last).Minutes()*l.PerMinute) < 1
}

// Quota counts messages per key over a sliding hour (or window, when set).
type Quota struct {
	mu     sync.Mutex
	sent   map[string][]time.Time
	window time.Duration
}

func (q *Quota) span() time.Duration {
	if q.window == 0 {
		return time.Hour
	}
	return q.window
}

// forget takes back the last message allow recorded for keys.
func (q *Quota) forget(keys []string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, k := range keys {
		if v := q.sent[k]; len(v) > 0 {
			q.sent[k] = v[:len(v)-1]
		}
	}
}

// HourAndDay limits text messages per hour and per day; a message refused by one limit
// counts against none.
type HourAndDay struct {
	hour, day *Quota
}

// NewHourAndDay counts by the hour and by the day.
func NewHourAndDay() *HourAndDay {
	return &HourAndDay{hour: &Quota{}, day: &Quota{window: 24 * time.Hour}}
}

// Allow records one message, if both limits have room.
func (q *HourAndDay) Allow(hour, day Window) bool {
	if !q.hour.Allow(hour.Keys, hour.Limits) {
		return false
	}
	if !q.day.Allow(day.Keys, day.Limits) {
		q.hour.forget(hour.Keys)
		return false
	}
	return true
}

// Allow records one message against every key, if each is under its limit: a message
// refused by one limit counts against none, so only mail actually sent is counted.
func (q *Quota) Allow(keys []string, limits []int) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	now := time.Now()
	if q.sent == nil {
		q.sent = map[string][]time.Time{}
	}
	if len(q.sent) > 10000 { // forget idle keys
		for k, v := range q.sent {
			if len(v) == 0 || now.Sub(v[len(v)-1]) > q.span() {
				delete(q.sent, k)
			}
		}
	}
	ok := true
	for i, k := range keys {
		recent := q.sent[k][:0]
		for _, t := range q.sent[k] {
			if now.Sub(t) < q.span() {
				recent = append(recent, t)
			}
		}
		q.sent[k] = recent
		ok = ok && len(recent) < limits[i]
	}
	if ok {
		for _, k := range keys {
			q.sent[k] = append(q.sent[k], now)
		}
	}
	return ok
}

// Window is a set of keys, each with its limit, counted over one window.
type Window struct {
	Keys   []string
	Limits []int
	Window time.Duration
}

// Once lets an event through at most once per period per key (in memory).
type Once struct {
	mu   sync.Mutex
	last map[string]time.Time
}

// Allow reports whether the key's event may happen now, and records that it did.
func (o *Once) Allow(key string, period time.Duration) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	now := time.Now()
	if o.last == nil {
		o.last = map[string]time.Time{}
	}
	if len(o.last) > 10000 {
		for k, t := range o.last {
			if now.Sub(t) > 24*time.Hour {
				delete(o.last, k)
			}
		}
	}
	if t, ok := o.last[key]; ok && now.Sub(t) < period {
		return false
	}
	o.last[key] = now
	return true
}

// Counts counts events per key in a fixed window from the first (this instance's
// Count; Redis's when configured).
type Counts struct {
	mu        sync.Mutex
	m         map[string]*failureWindow
	lastSweep time.Time
}

type failureWindow struct {
	start time.Time
	n     int
}

// Add counts one event.
func (f *Counts) Add(key string, window time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := time.Now()
	if f.m == nil {
		f.m = map[string]*failureWindow{}
	}
	if now.Sub(f.lastSweep) > time.Minute {
		for k, c := range f.m {
			if now.Sub(c.start) > 24*time.Hour {
				delete(f.m, k)
			}
		}
		f.lastSweep = now
	}
	c := f.m[key]
	if c == nil || now.Sub(c.start) > window {
		c = &failureWindow{start: now}
		f.m[key] = c
	}
	c.n++
}

// Count is the number of events in the key's current window.
func (f *Counts) Count(key string, window time.Duration) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.m[key]
	if c == nil || time.Since(c.start) > window {
		return 0
	}
	return c.n
}
