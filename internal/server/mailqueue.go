package server

import (
	"context"
	"sync"
	"time"

	"github.com/Imposter/gatehouse/internal/mail"
)

// mailOut sends mail in the background, one message at a time per recipient and in the order
// it was queued, so when a new link replaces an earlier one the replaced link never arrives
// last. Different recipients send in parallel. The quotas in reserveMail bound what queues.
type mailOut struct {
	mu      sync.Mutex
	pending map[string][]mail.Message // by recipient; present while that recipient's sender runs
}

func (q *mailOut) send(s *Server, to string, msg mail.Message) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.pending == nil {
		q.pending = map[string][]mail.Message{}
	}
	if list, running := q.pending[to]; running {
		q.pending[to] = append(list, msg)
		return
	}
	q.pending[to] = nil
	go func() {
		for {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			if err := s.mailer.Send(ctx, to, msg); err != nil {
				s.log.Error("sending email failed", "err", err)
			}
			cancel()
			q.mu.Lock()
			list := q.pending[to]
			if len(list) == 0 {
				delete(q.pending, to)
				q.mu.Unlock()
				return
			}
			msg, q.pending[to] = list[0], list[1:]
			q.mu.Unlock()
		}
	}()
}

// wait returns once every queued message has been handed to the mailer (for tests).
func (q *mailOut) wait() {
	for {
		q.mu.Lock()
		n := len(q.pending)
		q.mu.Unlock()
		if n == 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
}
