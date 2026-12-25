package server

import (
	"context"
	"errors"
	"time"

	"github.com/Imposter/gatehouse/internal/limits"
)

// ---- the Server's view: Redis if configured and answering, else this instance's count ----

func (s *Server) sharedFailed(err error) {
	if errors.Is(err, context.Canceled) {
		return // the client went away, not Redis
	}
	if s.shared.Failed() {
		s.log.Warn("redis unavailable; limits are per instance until it is back", "err", err)
	}
}

func (s *Server) allowRate(ctx context.Context, name, key string) bool {
	l := s.limits[name]
	if l.PerMinute <= 0 {
		return true
	}
	if s.shared != nil && s.shared.Up() {
		ok, err := s.shared.AllowRate(ctx, name, key, l.PerMinute)
		if err == nil {
			return ok
		}
		s.sharedFailed(err)
	}
	return l.Allow(key)
}

// rateExhausted reports whether key has no request left under the named limit, without
// using one: for limits that count only failures (wrong device codes), checked first.
func (s *Server) rateExhausted(ctx context.Context, name, key string) bool {
	l := s.limits[name]
	if l.PerMinute <= 0 {
		return false
	}
	if s.shared != nil && s.shared.Up() {
		ex, err := s.shared.RateExhausted(ctx, name, key, l.PerMinute)
		if err == nil {
			return ex
		}
		s.sharedFailed(err)
	}
	return l.Exhausted(key)
}

func (s *Server) allowMail(ctx context.Context, keys []string, limits []int) bool {
	if s.shared != nil && s.shared.Up() {
		ok, err := s.shared.AllowQuota(ctx, keys, limits, time.Hour)
		if err == nil {
			return ok
		}
		s.sharedFailed(err)
	}
	return s.mailQuota.Allow(keys, limits)
}

// allowSMS records a text message against hourly and daily limits (see smsQuota).
func (s *Server) allowSMS(ctx context.Context, hour, day limits.Window) bool {
	if s.shared != nil && s.shared.Up() {
		ok, err := s.shared.AllowQuotas(ctx, "sms", []limits.Window{hour, day})
		if err == nil {
			return ok
		}
		s.sharedFailed(err)
	}
	return s.smsQuota.Allow(hour, day)
}

func (s *Server) allowNotice(ctx context.Context, key string, period time.Duration) bool {
	if s.shared != nil && s.shared.Up() {
		ok, err := s.shared.AllowOnce(ctx, key, period)
		if err == nil {
			return ok
		}
		s.sharedFailed(err)
	}
	return s.notices.Allow(key, period)
}
