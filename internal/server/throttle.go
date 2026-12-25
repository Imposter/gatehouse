package server

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/Imposter/gatehouse/internal/store"
)

// sourceKey groups client addresses the way they are allocated: an IPv4 address on its own,
// an IPv6 address by its /64 (one host or home network can use any address in it).
func sourceKey(ip string) string {
	return prefixKey(ip, 32, 64)
}

// nat64 is the well-known NAT64 prefix: an IPv6-only server behind a NAT64 gateway sees
// IPv4 clients as 64:ff9b::<IPv4 address>.
var nat64 = netip.MustParsePrefix("64:ff9b::/96")

// prefixKey is the address's network: the first v4 bits of an IPv4 address, v6 of IPv6.
// IPv4-mapped and NAT64 addresses count as the IPv4 address they carry.
func prefixKey(ip string, v4, v6 int) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	a = a.Unmap()
	if nat64.Contains(a) {
		b := a.As16()
		a = netip.AddrFrom4([4]byte(b[12:]))
	}
	bits := v4
	if a.Is6() {
		bits = v6
	}
	if bits >= a.BitLen() {
		return a.String()
	}
	p, _ := a.Prefix(bits)
	return p.String()
}

// accountWideFactor is how many times max_failed_logins an account takes from all networks
// together.
const accountWideFactor = 10

// attempt reserves one password guess against the account, before it is checked. The
// limit is per account and source network (max_failed_logins), so a stranger can't lock
// the owner out from elsewhere, plus an account-wide ceiling ten times higher against
// guesses spread over many networks. That ceiling pauses password sign-in from networks
// the owner hasn't signed in from before, and emails the owner when it trips.
func (s *Server) attempt(r *http.Request, userID, email string) bool {
	if s.lockedOut(r, userID) {
		return false
	}
	max := s.cfg().Local.MaxFailedLogins
	a, err := s.store.ReserveAttempt(r.Context(), userID, store.ThrottlePassword, sourceKey(ipFrom(r.Context())), max, accountWideFactor*max, s.cfg().Local.Lockout.D())
	if err != nil {
		// Refused, so a database problem can't open the door to unlimited guesses; logged,
		// so a refusal that isn't a lock is visible.
		s.dbWarn("password attempt not reserved", err)
		return false
	}
	if a.AccountLocked && email != "" {
		s.audit(r, store.AuditEvent{Event: "account_locked", UserID: userID})
	}
	if a.AccountLocked && email != "" && s.cfg().Local.Notify() {
		u, _ := s.store.User(r.Context(), userID) // for the language; nil is the default's
		m := s.mailText(r, u)
		s.sendMail(r, mailSecurity, email, letter{text: m, Subject: m.T("mail.throttled.subject"), Intro: m.T("mail.throttled.intro", "duration", m.duration(s.cfg().Local.Lockout.D()))})
	}
	return a.Allowed
}

// attemptCode reserves one second-factor guess. Whoever gets this far knows the password,
// so the budget is max_failed_logins for the whole account, wherever the guesses come from.
// When it runs out the owner is told: someone has their password.
func (s *Server) attemptCode(r *http.Request, u *store.User) bool {
	if s.lockedOut(r, u.ID) {
		return false
	}
	max := s.cfg().Local.MaxFailedLogins
	a, err := s.store.ReserveAttempt(r.Context(), u.ID, store.ThrottleCode, sourceKey(ipFrom(r.Context())), max, max, s.cfg().Local.Lockout.D())
	if err != nil {
		s.dbWarn("second-factor attempt not reserved", err)
		return false
	}
	if a.AccountLocked || a.SourceLocked {
		s.audit(r, store.AuditEvent{Event: "second_factor_locked", UserID: u.ID})
		s.passwordKnown(r, u)
	}
	return a.Allowed
}

// passwordKnown tells the owner that someone with their password is guessing codes for the
// second step, at most once a lock period per account, so whoever is guessing can't use it
// to fill the owner's inbox or the security mail allowance.
func (s *Server) passwordKnown(r *http.Request, u *store.User) {
	if u.Email == "" || !s.allowNotice(r.Context(), "password_known:"+u.ID, s.cfg().Local.Lockout.D()) {
		return
	}
	m := s.mailText(r, u)
	s.sendMail(r, mailSecurity, u.Email, letter{text: m, Subject: m.T("mail.password_known.subject"), Intro: m.T("mail.password_known.intro")})
}

// failed records a wrong password or code in the account's day window, and emails the
// owner the first time in a day the count reaches the alert level: guessing slow enough
// never to lock is still noticed. Only checked guesses that were wrong count. It says
// whether this failure set off an alert (the lockout or the day's) whose email the owner
// is sent, or was sent lately.
func (s *Server) failed(r *http.Request, u *store.User, kind string) bool {
	alertAt := 10 * s.cfg().Local.MaxFailedLogins
	if kind == store.ThrottleCode {
		alertAt = 2 * s.cfg().Local.MaxFailedLogins
	}
	locked := s.countTowardLockout(r, u)
	alert, err := s.store.RecordFailure(context.WithoutCancel(r.Context()), u.ID, kind, alertAt)
	if err != nil {
		s.dbWarn("failed sign-in not recorded", err)
		return locked
	}
	if !alert || u.Email == "" {
		return locked
	}
	s.audit(r, store.AuditEvent{Event: "many_failed_logins", UserID: u.ID})
	if kind == store.ThrottleCode {
		s.passwordKnown(r, u) // only someone with the password gets to guess codes
		return true
	}
	if !s.cfg().Local.Notify() {
		return locked
	}
	m := s.mailText(r, u)
	s.sendMail(r, mailSecurity, u.Email, letter{text: m, Subject: m.T("mail.many_failures.subject"), Intro: m.T("mail.many_failures.intro")})
	return true
}

// wrongPassword records a wrong password (see failed) and, with
// passwords.wrong_password.notify_user, emails the owner that one was entered and from which
// network, at most once every notify_every per account. A failure that locked the account or set off the
// day's alert sends no second email: that one already says so.
func (s *Server) wrongPassword(r *http.Request, u *store.User) {
	if s.failed(r, u, store.ThrottlePassword) {
		return
	}
	wp := &s.cfg().Passwords.WrongPassword
	email := wp.NotifyUser && u.Email != ""
	text := wp.NotifySMS && s.canText(u)
	if !email && !text || !s.allowNotice(r.Context(), "wrong_password:"+u.ID, wp.NotifyEvery.D()) {
		return
	}
	s.audit(r, store.AuditEvent{Event: "wrong_password_notified", UserID: u.ID})
	m := s.mailText(r, u)
	if text {
		s.textNotice(r, u, "wrong_password", m.T("mail.sms.wrong_password", "name", s.cfg().Passkeys.RPName, "ip", ipFrom(r.Context())))
	}
	if !email {
		return
	}
	l := letter{
		text:    m,
		Subject: m.T("mail.wrong_password.subject"),
		Intro:   m.T("mail.wrong_password.intro", "ip", ipFrom(r.Context())),
		Note:    m.T("mail.wrong_password.note"),
	}
	if s.cfg().LocalEnabled() && s.mailer != nil {
		l.Action, l.Link = m.T("mail.wrong_password.action"), s.cfg().URL("/ui/forgot")
	}
	s.sendMail(r, mailSecurity, u.Email, l)
}

// lockedOut reports whether the account is locked (lockout.max_failures). A locked account
// is refused before its password or code is checked, and answers like a wrong password, so
// the lock doesn't reveal that the account exists. A database error counts as locked: the
// guess counting fails closed the same way.
func (s *Server) lockedOut(r *http.Request, userID string) bool {
	if !s.cfg().Lockout.Enabled() {
		return false
	}
	until, err := s.store.LockedOut(r.Context(), userID)
	if err != nil {
		s.dbWarn("account lockout not read", err)
		return true
	}
	return until > 0
}

// countTowardLockout counts a wrong password or code toward the account's lockout, and
// when it locks the account, records it and (with notify_user) emails the owner: the lock
// is temporary, and nobody but an admin or the owner's own reset link lifts it sooner. It
// says whether this failure locked the account.
func (s *Server) countTowardLockout(r *http.Request, u *store.User) bool {
	l := &s.cfg().Lockout
	if !l.Enabled() {
		return false
	}
	until, err := s.store.RecordLockoutFailure(context.WithoutCancel(r.Context()), u.ID, l.MaxFailures, l.Window.D(), l.Duration.D())
	if err != nil {
		s.dbWarn("failure not counted toward the lockout", err)
		return false
	}
	if until == 0 {
		return false
	}
	s.audit(r, store.AuditEvent{Event: "account_locked_out", UserID: u.ID, Detail: map[string]any{"until": until, "failures": l.MaxFailures}})
	email := l.Notify() && u.Email != ""
	text := l.NotifySMS && s.canText(u)
	if !email && !text {
		return false // no lock notice: a wrong-password notice may still go
	}
	if !s.allowNotice(r.Context(), "lockout:"+u.ID, l.Duration.D()) {
		return true
	}
	m := s.mailText(r, u)
	if text {
		s.textNotice(r, u, "locked_out", m.T("mail.sms.locked_out", "name", s.cfg().Passkeys.RPName, "duration", m.duration(l.Duration.D())))
	}
	if !email {
		return true
	}
	link := ""
	if s.cfg().LocalEnabled() && s.mailer != nil {
		link = s.cfg().URL("/ui/forgot")
	}
	l2 := letter{text: m, Subject: m.T("mail.locked_out.subject"), Intro: m.T("mail.locked_out.intro", "duration", m.duration(l.Duration.D()))}
	if link != "" {
		l2.Action, l2.Link, l2.Note = m.T("mail.locked_out.action"), link, m.T("mail.locked_out.note")
	}
	s.sendMail(r, mailSecurity, u.Email, l2)
	return true
}

// onceEvery lets an event through at most once per period per key (in memory).
type onceEvery struct {
	mu   sync.Mutex
	last map[string]time.Time
}

func (o *onceEvery) allow(key string, period time.Duration) bool {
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

// dbWarn logs a store error on the sign-in path, unless the request simply ended.
func (s *Server) dbWarn(msg string, err error) {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return
	}
	s.log.Warn(msg, "err", err)
}
