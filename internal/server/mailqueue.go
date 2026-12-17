package server

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/Imposter/gatehouse/internal/mail"
	"github.com/Imposter/gatehouse/internal/store"
)

// Account emails go through the database's mail outbox (store/outbox.go): a request queues
// the message and returns, and a worker on every instance (RunMail) hands queued messages to
// the mail server. A restart, a crash or a mail server that is down for a while loses no
// mail, mail to one address still arrives in the order it was made (so a link that replaced
// an earlier one never arrives before it), and any instance can send what another queued.
//
// Messages hold working links, so they are sealed with secret_key_file (every instance must
// have the same one) and bound to their recipient. A message is removed once the mail server
// has taken it, or given up when its link has expired (letter.ValidFor) or the server
// refused the address for good.

const (
	// mailLease is how long a worker holds a message it is sending; past it, another
	// instance may send it again. Well over a send's own timeout.
	mailLease = 3 * time.Minute
	// mailSendTimeout bounds one attempt.
	mailSendTimeout = time.Minute
	// mailPoll is how often an idle worker looks for mail it wasn't woken for: retries that
	// have come due, and mail other instances (or the CLI) queued.
	mailPoll = 5 * time.Second
	// mailBatch is how many messages (each to a different address) a worker sends at once.
	mailBatch = 8
	// mailValidFor is how long a message without a link is retried.
	mailValidFor = 24 * time.Hour
)

// mailRetryDelay is the pause after a failed attempt: 30s, doubling, at most 15 minutes.
func mailRetryDelay(attempts int) time.Duration {
	d := 30 * time.Second
	for i := 1; i < attempts && d < 15*time.Minute; i++ {
		d *= 2
	}
	return min(d, 15*time.Minute)
}

// envelope is what a queued row holds, sealed.
type envelope struct {
	To  string       `json:"to"`
	Msg mail.Message `json:"msg"`
}

func mailSealContext(recipient string) string { return "mail:" + strings.ToLower(recipient) }

// mailWorker wakes this instance's worker when a message is queued here.
type mailWorker struct {
	once sync.Once
	wake chan struct{}
}

func (w *mailWorker) ch() chan struct{} {
	w.once.Do(func() { w.wake = make(chan struct{}, 1) })
	return w.wake
}

func (w *mailWorker) poke() {
	select {
	case w.ch() <- struct{}{}:
	default:
	}
}

// deliverMail queues a message already counted by reserveMail.
func (s *Server) deliverMail(to string, l letter) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s.queueMail(ctx, to, l); err != nil {
		s.log.Error("queueing email failed", "err", err)
	}
}

// queueMail seals a letter and puts it in the outbox.
func (s *Server) queueMail(ctx context.Context, to string, l letter) error {
	raw, err := json.Marshal(envelope{To: to, Msg: s.compose(l)})
	if err != nil {
		return err
	}
	valid := l.ValidFor
	if valid <= 0 {
		valid = mailValidFor
	}
	if err := s.store.EnqueueMail(ctx, to, s.box.seal(raw, mailSealContext(to)), valid); err != nil {
		return err
	}
	s.mailWorker.poke()
	return nil
}

// RunMail sends queued mail until ctx is done, then finishes the messages it is sending and
// returns. Without a mailer it returns at once. Run one per instance; they share the work.
func (s *Server) RunMail(ctx context.Context) {
	if s.mailer == nil {
		return
	}
	for {
		n, err := s.sendMailRound(ctx)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			s.dbWarn("mail queue not read", err)
		}
		if n > 0 && err == nil {
			continue // there may be more waiting
		}
		select {
		case <-ctx.Done():
			return
		case <-s.mailWorker.ch():
		case <-time.After(mailPoll):
		}
	}
}

// sendMailRound claims a batch of due messages and sends them, each to a different address,
// at once. It returns how many it claimed.
func (s *Server) sendMailRound(ctx context.Context) (int, error) {
	batch, err := s.store.ClaimMail(ctx, mailLease, mailBatch)
	var wg sync.WaitGroup
	for _, m := range batch {
		// Not ctx: a message being sent is finished, and its row settled, even at shutdown.
		wg.Go(func() { s.sendQueued(context.WithoutCancel(ctx), m) })
	}
	wg.Wait()
	return len(batch), err
}

func (s *Server) sendQueued(ctx context.Context, m *store.OutboxMail) {
	giveUp := func(reason string, err error) {
		s.log.Warn("email given up", "reason", reason, "attempts", m.Attempts, "err", err)
		s.metrics.Delivery(s.Realm(), "mail", "failed")
		s.store.Audit(ctx, &store.AuditEvent{Event: "mail_failed", Detail: map[string]any{"reason": reason, "attempts": m.Attempts}})
		if err := s.store.FinishMail(ctx, m); err != nil {
			s.dbWarn("mail not removed from the queue", err)
		}
	}
	if time.Now().Unix() >= m.ExpiresAt {
		giveUp("expired", nil)
		return
	}
	raw, err := s.box.open(m.Body, mailSealContext(m.Recipient))
	var env envelope
	if err == nil {
		err = json.Unmarshal(raw, &env)
	}
	if err != nil || !strings.EqualFold(env.To, m.Recipient) {
		// Most likely queued by an instance with another secret_key_file.
		giveUp("unreadable (is secret_key_file the same on every instance?)", errors.Join(err, errors.New("cannot open the queued message")))
		return
	}
	sendCtx, cancel := context.WithTimeout(ctx, mailSendTimeout)
	err = s.mailer.Send(sendCtx, env.To, env.Msg)
	cancel()
	switch {
	case err == nil:
		s.metrics.Delivery(s.Realm(), "mail", "delivered")
		if err := s.store.FinishMail(ctx, m); err != nil {
			s.dbWarn("sent email not removed from the queue (it may be sent again)", err)
		}
	case mail.Permanent(err):
		giveUp("rejected", err)
	default:
		s.metrics.Delivery(s.Realm(), "mail", "retry")
		delay := mailRetryDelay(m.Attempts)
		s.log.Error("sending email failed; will retry", "err", err, "attempts", m.Attempts, "retry_in", delay.String())
		if err := s.store.RetryMail(ctx, m, delay); err != nil {
			s.dbWarn("failed email not rescheduled (retried when its lease ends)", err)
		}
	}
}

// waitMail returns once the outbox is empty, or after timeout (for tests).
func (s *Server) waitMail(timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if n, err := s.store.PendingMail(context.Background()); err == nil && n == 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
}
