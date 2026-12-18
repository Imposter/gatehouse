package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/store"
	"github.com/Imposter/gatehouse/internal/webhooks"
)

// Webhooks: the realm's audit events, sent on to the configured endpoints as Standard
// Webhooks. The store queues them with the audit rows (store/webhooks.go); RunWebhooks, on
// every instance, delivers them. Each attempt is signed afresh (webhook-timestamp is the
// attempt's), follows no redirects, has the webhook's timeout and reads little of the
// answer. A 2xx answer delivers the message; anything else is retried with exponential
// backoff until the webhook's retry_for has passed. Delivery is at least once, unordered:
// receivers deduplicate by webhook-id.

const (
	webhookLease       = time.Minute // well over the longest timeout (30s)
	webhookPoll        = 2 * time.Second
	webhookBatch       = 16
	webhookResponseMax = 4 << 10
	webhookUserAgent   = "Gatehouse-Webhooks/1"
)

// webhookRetryDelay is the pause after the attempts-th failed attempt: 5s doubling to an
// hour, with a fifth either way of jitter so that a receiver coming back isn't hit by every
// retry at once.
func webhookRetryDelay(attempts int) time.Duration {
	d := 5 * time.Second
	for i := 1; i < attempts && d < time.Hour; i++ {
		d *= 2
	}
	d = min(d, time.Hour)
	return d + time.Duration((rand.Float64()*0.4-0.2)*float64(d))
}

// newWebhookClient is the HTTP client deliveries go out through. The URLs are the
// operator's, so any host; but no redirects (a receiver can't send the events elsewhere).
func newWebhookClient(rt http.RoundTripper) *http.Client {
	return &http.Client{Transport: rt, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// RunWebhooks delivers queued webhook messages until ctx is done, then finishes the ones it
// is delivering and returns.
func (s *Server) RunWebhooks(ctx context.Context) {
	if len(s.cfg().Webhooks) == 0 {
		return
	}
	for {
		n, err := s.webhookRound(ctx)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			s.dbWarn("webhook queue not read", err)
		}
		if n > 0 && err == nil {
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-s.webhookWorker.ch():
		case <-time.After(webhookPoll):
		}
	}
}

func (s *Server) webhookRound(ctx context.Context) (int, error) {
	batch, err := s.store.ClaimWebhookDeliveries(ctx, webhookLease, webhookBatch)
	var wg sync.WaitGroup
	for _, d := range batch {
		wg.Go(func() { s.deliverWebhook(context.WithoutCancel(ctx), d) })
	}
	wg.Wait()
	return len(batch), err
}

func (s *Server) deliverWebhook(ctx context.Context, d *store.WebhookDelivery) {
	realm := s.Realm()
	h := s.cfg().Webhook(d.WebhookID)
	settle := func(delivered bool, r store.WebhookResult) {
		if _, err := s.store.FinishWebhookDelivery(ctx, d, delivered, r); err != nil {
			s.dbWarn("webhook delivery not recorded (it may be sent again)", err)
		}
	}
	if h == nil {
		s.metrics.Delivery(realm, "webhook", "failed")
		settle(false, store.WebhookResult{Error: "the webhook is no longer configured"})
		return
	}
	res := s.postWebhook(ctx, h, d)
	switch {
	case res.Status >= 200 && res.Status < 300:
		s.metrics.Delivery(realm, "webhook", "delivered")
		settle(true, res)
	case time.Now().Unix() >= d.ExpiresAt:
		s.metrics.Delivery(realm, "webhook", "failed")
		s.log.Warn("webhook delivery given up", "webhook", h.ID, "event", d.EventType, "msg_id", d.MsgID, "attempts", d.Attempts, "status", res.Status, "err", res.Error)
		settle(false, res)
	default:
		s.metrics.Delivery(realm, "webhook", "retry")
		delay := webhookRetryDelay(d.Attempts)
		s.log.Info("webhook not delivered; will retry", "webhook", h.ID, "msg_id", d.MsgID, "status", res.Status, "err", res.Error, "attempts", d.Attempts, "retry_in", delay.String())
		if err := s.store.RetryWebhookDelivery(ctx, d, delay, res); err != nil {
			s.dbWarn("failed webhook delivery not rescheduled (retried when its lease ends)", err)
		}
	}
}

// postWebhook makes one attempt.
func (s *Server) postWebhook(ctx context.Context, h *config.Webhook, d *store.WebhookDelivery) store.WebhookResult {
	ctx, cancel := context.WithTimeout(ctx, h.Timeout.D())
	defer cancel()
	ts := time.Now().Unix()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.URL, bytes.NewReader(d.Payload))
	if err != nil {
		return store.WebhookResult{Error: "request not made"}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", webhookUserAgent)
	req.Header.Set(webhooks.HeaderID, d.MsgID)
	req.Header.Set(webhooks.HeaderTimestamp, strconv.FormatInt(ts, 10))
	req.Header.Set(webhooks.HeaderSignature, webhooks.Sign(h.Keys(), d.MsgID, ts, d.Payload))
	resp, err := s.webhookHTTP.Do(req)
	if err != nil {
		// Not the error itself: it can name addresses and, for some failures, the URL.
		why := "no answer"
		if errors.Is(err, context.DeadlineExceeded) {
			why = "timed out"
		}
		return store.WebhookResult{Error: why}
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, webhookResponseMax))
	resp.Body.Close()
	r := store.WebhookResult{Status: resp.StatusCode}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		r.Error = fmt.Sprintf("answered %d", resp.StatusCode)
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			r.Error += " (redirects are not followed)"
		}
	}
	return r
}

// ---- admin API -----------------------------------------------------------------------------

// WebhookInfo is a webhook as the admin API and CLI show it (never its secret).
type WebhookInfo struct {
	ID         string   `json:"id"`
	URL        string   `json:"url"`
	Events     []string `json:"events"`
	IncludePII bool     `json:"include_pii"`
	Pending    int64    `json:"pending"`
	// Failed counts the deliveries given up in the delivery log (the last week).
	Failed int64 `json:"failed"`
}

// Webhooks lists the realm's webhooks, with how many deliveries wait and how many of the
// last week's were given up.
func (s *Server) Webhooks(ctx context.Context) ([]WebhookInfo, error) {
	out := []WebhookInfo{}
	for _, h := range s.cfg().Webhooks {
		info := WebhookInfo{ID: h.ID, URL: h.URL, Events: h.Events, IncludePII: h.IncludePII}
		var err error
		if info.Pending, err = s.store.CountWebhookDeliveries(ctx, h.ID, store.WebhookPending); err != nil {
			return nil, err
		}
		if info.Failed, err = s.store.CountWebhookDeliveries(ctx, h.ID, store.WebhookFailed); err != nil {
			return nil, err
		}
		out = append(out, info)
	}
	return out, nil
}

// ErrNoWebhook is a webhook id the realm doesn't configure.
var ErrNoWebhook = errors.New("no such webhook")

// RedeliverWebhook sends a delivery again (with its message ID, so receivers that have it
// drop it), retried for the webhook's retry_for.
func (s *Server) RedeliverWebhook(ctx context.Context, webhookID string, id int64) error {
	h := s.cfg().Webhook(webhookID)
	if h == nil {
		return ErrNoWebhook
	}
	if err := s.store.Redeliver(ctx, webhookID, id, h.RetryFor.D()); err != nil {
		return err
	}
	s.webhookWorker.poke()
	return nil
}

// TestWebhook queues a webhook.test message, and returns its message ID.
func (s *Server) TestWebhook(ctx context.Context, webhookID string) (string, error) {
	h := s.cfg().Webhook(webhookID)
	if h == nil {
		return "", ErrNoWebhook
	}
	m := webhooks.TestMessage(s.Realm(), h)
	if err := s.store.EnqueueWebhook(ctx, m); err != nil {
		return "", err
	}
	s.webhookWorker.poke()
	return m.MsgID, nil
}

func (s *Server) adminWebhooks(w http.ResponseWriter, r *http.Request) {
	list, err := s.Webhooks(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Webhooks []WebhookInfo `json:"webhooks"`
	}{list})
}

func (s *Server) adminWebhookDeliveries(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if s.cfg().Webhook(id) == nil {
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	status := q.Get("status")
	switch status {
	case "", store.WebhookPending, store.WebhookDelivered, store.WebhookFailed:
	default:
		writeJSON(w, http.StatusBadRequest, apiErrorDesc{Error: "invalid_request", Description: "status is pending, delivered or failed"})
		return
	}
	list, err := s.store.WebhookDeliveries(r.Context(), store.WebhookFilter{WebhookID: id, Status: status, Limit: limit, Payload: q.Get("payload") == "true"})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Deliveries []*store.WebhookDelivery `json:"deliveries"`
	}{list})
}

func (s *Server) adminRedeliverWebhook(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("delivery"), 10, 64)
	if err == nil {
		err = s.RedeliverWebhook(r.Context(), r.PathValue("id"), id)
	}
	switch {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, store.ErrNotFound) || errors.Is(err, ErrNoWebhook) || errors.Is(err, strconv.ErrSyntax) || errors.Is(err, strconv.ErrRange):
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
	default:
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
	}
}

func (s *Server) adminTestWebhook(w http.ResponseWriter, r *http.Request) {
	msgID, err := s.TestWebhook(r.Context(), r.PathValue("id"))
	switch {
	case errors.Is(err, ErrNoWebhook):
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
	case err != nil:
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
	default:
		writeJSON(w, http.StatusAccepted, struct {
			MsgID string `json:"msg_id"`
		}{msgID})
	}
}
