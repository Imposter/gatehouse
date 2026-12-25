package server

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/Imposter/gatehouse/internal/store"
	"github.com/Imposter/gatehouse/internal/upstream"
)

// Telling providers that an account is gone: the refresh token of a provider that wants to
// know (upstream.Revoker) is kept with the identity, sealed, and revoked once the identity is
// deleted (store/revocations.go).

const (
	revokeLease   = time.Minute // well over a request's own timeout
	revokeTimeout = 10 * time.Second
	revokeBatch   = 8
	revokePoll    = 10 * time.Second
	// The pause after a failed attempt: revokeRetryMin, doubling, at most revokeRetryMax.
	revokeRetryMin = 30 * time.Second
	revokeRetryMax = time.Hour
)

func upstreamTokenContext(upstreamID string) string { return "upstream-token:" + upstreamID }

// runRevocations revokes the provider tokens of deleted accounts (store/revocations.go)
// until ctx is done.
func (s *Server) runRevocations(ctx context.Context) {
	for {
		n, err := s.revokeRound(ctx)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			s.dbWarn("revocation queue not read", err)
		}
		if n > 0 && err == nil {
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(revokePoll):
		}
	}
}

func (s *Server) revokeRound(ctx context.Context) (int, error) {
	batch, err := s.store.ClaimRevocations(ctx, revokeLease, revokeBatch)
	var wg sync.WaitGroup
	for _, x := range batch {
		// Not ctx: a request under way is finished, and its row settled, even at shutdown.
		wg.Go(func() { s.revokeUpstreamToken(context.WithoutCancel(ctx), x) })
	}
	wg.Wait()
	return len(batch), err
}

func (s *Server) revokeUpstreamToken(ctx context.Context, x *store.UpstreamRevocation) {
	done := func(event string, detail map[string]any) {
		detail["upstream"], detail["attempts"] = x.Upstream, x.Attempts
		s.store.Audit(ctx, &store.AuditEvent{Event: event, Detail: detail})
		if err := s.store.FinishRevocation(ctx, x); err != nil {
			s.dbWarn("revocation not removed from the queue", err)
		}
	}
	giveUp := func(reason string) {
		s.log.Warn("upstream token not revoked", "upstream", x.Upstream, "reason", reason, "attempts", x.Attempts)
		done("upstream_token_revoke_failed", map[string]any{"reason": reason})
	}
	if s.cfg().Upstream(x.Upstream) == nil {
		giveUp("the upstream is no longer configured")
		return
	}
	if time.Now().Unix() >= x.ExpiresAt {
		giveUp("expired")
		return
	}
	token, err := s.box.open(x.Token, upstreamTokenContext(x.Upstream))
	if err != nil {
		giveUp("the kept token can't be opened (another secret_key_file?)")
		return
	}
	permanent, err := s.revokeAtProvider(ctx, x.Upstream, string(token))
	switch {
	case err == nil:
		done("upstream_token_revoked", map[string]any{})
	case permanent:
		giveUp(err.Error())
	default:
		s.log.Warn("upstream token not revoked yet", "upstream", x.Upstream, "attempts", x.Attempts, "err", err)
		if err := s.store.RetryRevocation(ctx, x, revokeRetryDelay(x.Attempts)); err != nil {
			s.dbWarn("revocation not released", err)
		}
	}
}

func revokeRetryDelay(attempts int) time.Duration {
	d := revokeRetryMin
	for i := 1; i < attempts && d < revokeRetryMax; i++ {
		d *= 2
	}
	return min(d, revokeRetryMax)
}

// revokeAtProvider revokes a refresh token at the upstream. permanent: trying again won't help.
func (s *Server) revokeAtProvider(ctx context.Context, id, token string) (permanent bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, revokeTimeout)
	defer cancel()
	p, err := s.upstream(ctx, id)
	if err != nil {
		return false, err
	}
	r, ok := p.(upstream.Revoker)
	if !ok {
		return true, errors.New("the upstream is another kind of provider now")
	}
	return r.Revoke(ctx, token)
}
