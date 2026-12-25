package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Imposter/gatehouse/internal/cimd"
	"github.com/Imposter/gatehouse/internal/keys"
	"github.com/Imposter/gatehouse/internal/store"
)

// Notifications Gatehouse sends to clients over the back channel: logout tokens (OpenID
// Connect Back-Channel Logout 1.0) and CIBA pings. They wait in the database
// (store/backchannel.go) until a worker on any instance (RunDeliveries) has delivered them,
// so a restart or a client that is down for a while loses nothing: a failed delivery is
// retried, 10 s after the first attempt and doubling up to 10 minutes between attempts,
// until it expires (a day for a logout, the CIBA request's life for a ping).
//
// Configured clients are trusted configuration, so their URLs may be on any host
// (internal ones included). Metadata-document and registered clients name their own URLs,
// so theirs are delivered only to public addresses, through the address-guarded transport.
// Either way a delivery has a timeout, follows no redirects and reads little of the answer.

const (
	// deliveryLease is how long a worker holds a notification it is delivering; past it,
	// another instance may deliver it again. Well over a delivery's own timeout.
	deliveryLease = time.Minute
	// deliveryTimeout bounds one attempt.
	deliveryTimeout = 10 * time.Second
	// deliveryPoll is how often an idle worker looks for notifications it wasn't woken for.
	deliveryPoll = 2 * time.Second
	// deliveryBatch is how many notifications a worker delivers at once.
	deliveryBatch = 16
	// deliveryResponseMax is as much of an answer as is read (and then ignored).
	deliveryResponseMax = 4 << 10
	// logoutTokenTTL is how long a logout token is valid.
	logoutTokenTTL = 2 * time.Minute

	eventBackchannelLogout = "http://schemas.openid.net/event/backchannel-logout"
)

// deliveryRetryDelay is the pause after a failed attempt: 10s, doubling, at most 10 minutes.
func deliveryRetryDelay(attempts int) time.Duration {
	d := 10 * time.Second
	for i := 1; i < attempts && d < 10*time.Minute; i++ {
		d *= 2
	}
	return min(d, 10*time.Minute)
}

// logoutClaims are a logout token (OpenID Connect Back-Channel Logout 1.0 §2.4). It has no
// nonce, so it can't pass for an ID token, and its typ is logout+jwt.
type logoutClaims struct {
	Issuer    string       `json:"iss"`
	Subject   string       `json:"sub,omitempty"`
	Audience  string       `json:"aud"`
	IssuedAt  int64        `json:"iat"`
	Expiry    int64        `json:"exp"`
	JTI       string       `json:"jti"`
	SessionID string       `json:"sid,omitempty"`
	Events    logoutEvents `json:"events"`
}

// logoutEvents is the events claim: the back-channel logout event, an empty object.
type logoutEvents struct {
	Logout struct{} `json:"http://schemas.openid.net/event/backchannel-logout"`
}

// pingBody is a CIBA ping notification (CIBA Core §10.2), and what a queued ping holds.
type pingBody struct {
	AuthReqID string `json:"auth_req_id"`
}

// sealedPing is a queued ping, sealed: the auth_req_id and the client's bearer token.
type sealedPing struct {
	AuthReqID string `json:"auth_req_id"`
	Token     string `json:"client_notification_token"`
}

func pingSealContext(clientID string) string { return "ciba-ping:" + clientID }

// deliveryWorker wakes this instance's worker when something was queued here.
type deliveryWorker struct {
	once sync.Once
	wake chan struct{}
}

func (w *deliveryWorker) ch() chan struct{} {
	w.once.Do(func() { w.wake = make(chan struct{}, 1) })
	return w.wake
}

func (w *deliveryWorker) poke() {
	select {
	case w.ch() <- struct{}{}:
	default:
	}
}

// newDeliveryClients builds the HTTP clients notifications go out through: one for
// configured clients, one (address-guarded, unless guarded is set) for the others.
func newDeliveryClients(guarded http.RoundTripper) (configured, other *http.Client) {
	noRedirects := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if guarded == nil {
		guarded = cimd.GuardedTransport(deliveryTimeout)
	}
	configured = &http.Client{Timeout: deliveryTimeout, CheckRedirect: noRedirects}
	other = &http.Client{Timeout: deliveryTimeout, CheckRedirect: noRedirects, Transport: guarded}
	return configured, other
}

// recordRPSession remembers that a session gave cl an ID token, if cl takes back-channel
// logout.
func (s *Server) recordRPSession(ctx context.Context, cl *client, sessionHash, userID string) {
	if cl.BackchannelLogoutURI == "" || sessionHash == "" {
		return
	}
	if err := s.store.RecordRPSession(ctx, sessionHash, cl.ID, userID); err != nil {
		s.dbWarn("client of a session not recorded (it won't hear the session end)", err)
	}
	s.deliveries.poke()
}

// RunDeliveries delivers queued notifications, back-channel and webhooks (RunWebhooks),
// until ctx is done, then finishes the ones it is delivering and returns. Run one per
// instance; they share the work.
func (s *Server) RunDeliveries(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Go(func() { s.RunWebhooks(ctx) })
	// (And keeps the runtime configuration current: a background loop like these.)
	wg.Go(func() { s.RunConfigSync(ctx) })
	// (And the directory syncs, which one instance at a time runs.)
	wg.Go(func() { s.RunDirectorySync(ctx) })
	// (And the provider tokens of deleted accounts, which are revoked at the provider.)
	wg.Go(func() { s.runRevocations(ctx) })
	defer wg.Wait()
	s.runBackchannel(ctx)
}

func (s *Server) runBackchannel(ctx context.Context) {
	for {
		n, err := s.deliverRound(ctx)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			s.dbWarn("notification queue not read", err)
		}
		if n > 0 && err == nil {
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-s.deliveries.ch():
		case <-time.After(deliveryPoll):
		}
	}
}

// deliverRound claims a batch of due notifications and delivers them at once. It returns
// how many it claimed.
func (s *Server) deliverRound(ctx context.Context) (int, error) {
	batch, err := s.store.ClaimDeliveries(ctx, deliveryLease, deliveryBatch)
	var wg sync.WaitGroup
	for _, d := range batch {
		// Not ctx: a delivery under way is finished, and its row settled, even at shutdown.
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.deliver(context.WithoutCancel(ctx), d)
		}()
	}
	wg.Wait()
	return len(batch), err
}

// errPermanent marks an answer that a retry won't change.
type errPermanent struct{ status int }

func (e *errPermanent) Error() string { return fmt.Sprintf("refused with status %d", e.status) }

func (s *Server) deliver(ctx context.Context, d *store.Delivery) {
	what := "backchannel_logout"
	if d.Kind == store.DeliverCIBAPing {
		what = "ciba_ping"
	}
	detail := func(extra map[string]any) map[string]any {
		out := map[string]any{"attempts": d.Attempts}
		if d.SID != "" {
			out["sid"] = d.SID
		}
		for k, v := range extra {
			out[k] = v
		}
		return out
	}
	finish := func() {
		if err := s.store.FinishDelivery(ctx, d); err != nil {
			s.dbWarn("delivered notification not removed from the queue (it may be sent again)", err)
		}
	}
	giveUp := func(reason string, err error) {
		s.log.Warn("notification given up", "kind", d.Kind, "client", d.ClientID, "reason", reason, "attempts", d.Attempts, "err", err)
		s.metrics.Delivery(s.Realm(), "backchannel", "failed")
		s.store.Audit(ctx, &store.AuditEvent{Event: what + "_failed", ClientID: d.ClientID, UserID: d.Subject, Detail: detail(map[string]any{"reason": reason})})
		finish()
	}
	if time.Now().Unix() >= d.ExpiresAt {
		giveUp("expired", nil)
		return
	}
	var cl *client
	var cerr error
	saml := strings.HasPrefix(d.ClientID, samlClientPrefix)
	if !saml {
		cl, cerr = s.resolveClient(ctx, d.ClientID)
	}
	var req *http.Request
	var err error
	switch d.Kind {
	case store.DeliverLogout:
		if saml {
			// A SAML service provider: a LogoutRequest over SOAP, if it takes one.
			if req, err = s.samlLogoutDelivery(ctx, d); req == nil && err == nil {
				finish()
				return
			}
			break
		}
		// A logout of the whole user goes only to clients that take one without a sid, and
		// none goes to a client that no longer takes back-channel logout.
		if cerr != nil || cl.BackchannelLogoutURI == "" || (d.SID == "" && cl.BackchannelLogoutSessionRequired) {
			finish()
			return
		}
		req, err = s.logoutRequest(ctx, cl, d)
	case store.DeliverCIBAPing:
		if saml || cerr != nil || cl.CIBAMode != store.CIBAPing || cl.CIBANotifyURI == "" {
			giveUp("the client no longer takes pings", cerr)
			return
		}
		req, err = s.pingRequest(ctx, cl, d)
	default:
		giveUp("unknown kind", nil)
		return
	}
	if err != nil {
		giveUp("not made", err)
		return
	}
	hc := s.bcOther
	if cl != nil && cl.Kind == kindConfig {
		hc = s.bcConfigured
	}
	err = post(hc, req)
	var perm *errPermanent
	switch {
	case err == nil:
		s.metrics.Delivery(s.Realm(), "backchannel", "delivered")
		s.store.Audit(ctx, &store.AuditEvent{Event: what + "_delivered", ClientID: d.ClientID, UserID: d.Subject, Detail: detail(nil)})
		finish()
	case errors.As(err, &perm):
		giveUp("rejected", err)
	default:
		s.metrics.Delivery(s.Realm(), "backchannel", "retry")
		delay := deliveryRetryDelay(d.Attempts)
		s.log.Info("notification not delivered; will retry", "kind", d.Kind, "client", d.ClientID, "err", err, "attempts", d.Attempts, "retry_in", delay.String())
		if err := s.store.RetryDelivery(ctx, d, delay); err != nil {
			s.dbWarn("failed notification not rescheduled (retried when its lease ends)", err)
		}
	}
}

// post sends a notification. A 2xx answer is success; another 4xx (but 408 and 429) or a
// redirect is the client refusing it for good; anything else is retried.
func post(hc *http.Client, req *http.Request) error {
	res, err := hc.Do(req)
	if err != nil {
		return err
	}
	io.Copy(io.Discard, io.LimitReader(res.Body, deliveryResponseMax))
	res.Body.Close()
	switch {
	case res.StatusCode >= 200 && res.StatusCode < 300:
		return nil
	case res.StatusCode == http.StatusRequestTimeout || res.StatusCode == http.StatusTooManyRequests || res.StatusCode >= 500:
		return fmt.Errorf("status %d", res.StatusCode)
	}
	return &errPermanent{res.StatusCode}
}

// logoutRequest signs a logout token for d (with the client's ID token algorithm) and
// builds its POST (§2.5).
func (s *Server) logoutRequest(ctx context.Context, cl *client, d *store.Delivery) (*http.Request, error) {
	now := time.Now()
	c := logoutClaims{
		Issuer: s.cfg().Issuer, Subject: d.Subject, Audience: cl.ID, IssuedAt: now.Unix(), Expiry: now.Add(logoutTokenTTL).Unix(),
		JTI: store.NewID(), SessionID: d.SID,
	}
	tok, err := s.keys.Sign(keys.TypLogout, c, s.responseAlg(cl))
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cl.BackchannelLogoutURI, bytes.NewBufferString(url.Values{"logout_token": {tok}}.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return req, nil
}

// pingRequest builds a CIBA ping (CIBA Core §10.2): the auth_req_id, with the client's
// notification token as a bearer token.
func (s *Server) pingRequest(ctx context.Context, cl *client, d *store.Delivery) (*http.Request, error) {
	raw, err := s.box.Open(d.Body, pingSealContext(cl.ID))
	if err != nil {
		return nil, errors.Join(err, errors.New("cannot open the queued ping (is secret_key_file the same on every instance?)"))
	}
	var p sealedPing
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, err
	}
	body, err := json.Marshal(pingBody{AuthReqID: p.AuthReqID})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cl.CIBANotifyURI, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+p.Token)
	return req, nil
}

// waitDeliveries delivers until the queue is empty, or after timeout (for tests).
func (s *Server) waitDeliveries(timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		s.deliverRound(context.Background())
		if n, err := s.store.PendingDeliveries(context.Background()); err == nil && n == 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
}
