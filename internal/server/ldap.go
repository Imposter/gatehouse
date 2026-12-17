package server

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	ldap "github.com/go-ldap/ldap/v3"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/store"
)

// LDAP and Active Directory: sign-in with the password form against a directory (bind as
// the user's entry), accounts linked by the entry's stable ID, and the periodic sync that
// disables accounts whose entry is gone or disabled and keeps mapped groups' membership.
//
// Every filter Gatehouse builds escapes what a user typed (RFC 4515, ldap.EscapeFilter);
// the operator's own filters are ANDed around it. Referrals are never followed (go-ldap
// doesn't chase them; a referral answer is an error).

var (
	errNoEntry     = errors.New("no directory entry")
	errAmbiguous   = errors.New("several directory entries match")
	errDirBusy     = errors.New("directory connections busy")
	errBadUsername = errors.New("not a username")
)

// ldapEntry is a user's entry, as Gatehouse uses it.
type ldapEntry struct {
	DN       string
	ID       string // the stable ID, as text
	Email    string
	Name     string
	Disabled bool
	MemberOf []string
	raw      *ldap.Entry
}

// directory is one LDAP provider's connections.
type directory struct {
	cfg  *config.LDAP
	idle chan *ldap.Conn // service-account connections, bound
	busy chan struct{}   // at most pool_size operations at once
	dial func() (*ldap.Conn, error)
	mu   sync.Mutex
}

func newDirectory(c *config.LDAP) *directory {
	d := &directory{cfg: c, idle: make(chan *ldap.Conn, c.PoolSize), busy: make(chan struct{}, c.PoolSize)}
	d.dial = d.connect
	return d
}

// directoryFor returns a provider's connections (made on first use).
func (s *Server) directoryFor(c *config.LDAP) *directory {
	s.ldapMu.Lock()
	defer s.ldapMu.Unlock()
	if s.ldapDirs == nil {
		s.ldapDirs = map[string]*directory{}
	}
	if d := s.ldapDirs[c.ID]; d != nil && d.cfg == c {
		return d
	}
	d := newDirectory(c)
	if s.ldapDial != nil {
		d.dial = func() (*ldap.Conn, error) { return s.ldapDial(d) }
	}
	s.ldapDirs[c.ID] = d
	return d
}

// connect opens a connection: TLS from the start (ldaps), or upgraded with StartTLS. Only
// a loopback ldap:// with insecure: true stays in the clear (the config refuses others).
func (d *directory) connect() (*ldap.Conn, error) {
	timeout := d.cfg.Timeout.D()
	dialer := &net.Dialer{Timeout: timeout}
	scheme, addr := d.cfg.Addr()
	var conn *ldap.Conn
	var err error
	if scheme == "ldaps" {
		conn, err = ldap.DialURL("ldaps://"+addr, ldap.DialWithDialer(dialer), ldap.DialWithTLSConfig(d.cfg.TLSConfig()))
	} else {
		conn, err = ldap.DialURL("ldap://"+addr, ldap.DialWithDialer(dialer))
	}
	if err != nil {
		return nil, err
	}
	conn.SetTimeout(timeout)
	if d.cfg.StartTLS() {
		if err := conn.StartTLS(d.cfg.TLSConfig()); err != nil {
			conn.Close()
			return nil, fmt.Errorf("starttls: %w", err)
		}
	}
	return conn, nil
}

// acquire takes one of the provider's operation slots, waiting at most its timeout.
func (d *directory) acquire(ctx context.Context) (func(), error) {
	t := time.NewTimer(d.cfg.Timeout.D())
	defer t.Stop()
	select {
	case d.busy <- struct{}{}:
		return func() { <-d.busy }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-t.C:
		return nil, errDirBusy
	}
}

// service returns a connection bound as the service account (or anonymous).
func (d *directory) service() (*ldap.Conn, error) {
	for {
		select {
		case c := <-d.idle:
			if !c.IsClosing() {
				return c, nil
			}
			c.Close()
			continue
		default:
		}
		break
	}
	c, err := d.dial()
	if err != nil {
		return nil, err
	}
	if d.cfg.BindDN != "" {
		if err := c.Bind(d.cfg.BindDN, d.cfg.BindPassword); err != nil {
			c.Close()
			return nil, fmt.Errorf("service bind: %w", err)
		}
	}
	return c, nil
}

// release gives a service connection back (or closes it after an error).
func (d *directory) release(c *ldap.Conn, failed bool) {
	if failed || c.IsClosing() {
		c.Close()
		return
	}
	select {
	case d.idle <- c:
	default:
		c.Close()
	}
}

// close closes the idle connections.
func (d *directory) close() {
	for {
		select {
		case c := <-d.idle:
			c.Close()
		default:
			return
		}
	}
}

// withService runs fn on a service connection, in one of the provider's slots.
func (d *directory) withService(ctx context.Context, fn func(*ldap.Conn) error) error {
	release, err := d.acquire(ctx)
	if err != nil {
		return err
	}
	defer release()
	c, err := d.service()
	if err != nil {
		return err
	}
	err = fn(c)
	// A result the server answered (no entry, too many) leaves the connection usable;
	// anything else (network, timeout) doesn't.
	d.release(c, err != nil && !errors.Is(err, errNoEntry) && !errors.Is(err, errAmbiguous))
	return err
}

// attributes are the attributes Gatehouse reads from a user entry.
func (d *directory) attributes() []string {
	a := d.cfg.Attributes
	out := []string{a.ID, a.Email, a.Name, "userAccountControl", "nsAccountLock"}
	if d.cfg.Groups.MemberOf != "" {
		out = append(out, d.cfg.Groups.MemberOf)
	}
	if d.cfg.Groups.MemberUID != "" {
		out = append(out, d.cfg.Groups.MemberUID)
	}
	for _, attr := range a.Custom {
		out = append(out, attr)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func (d *directory) scope() int {
	if d.cfg.Users.Scope == "one" {
		return ldap.ScopeSingleLevel
	}
	return ldap.ScopeWholeSubtree
}

// cleanUsername checks what someone typed as a username: printable, without control
// characters, at most 256 bytes. (It is escaped in the filter whatever it holds; this only
// turns away what no directory has as a username.)
func cleanUsername(u string) (string, error) {
	u = strings.TrimSpace(u)
	if u == "" || len(u) > 256 || !utf8.ValidString(u) {
		return "", errBadUsername
	}
	for _, r := range u {
		if unicode.IsControl(r) {
			return "", errBadUsername
		}
	}
	return u, nil
}

// userFilter is the search for a typed username: the operator's filter ANDed with any of the
// username attributes equal to it, the username escaped (RFC 4515).
func (d *directory) userFilter(username string) string {
	var b strings.Builder
	b.WriteString("(&")
	b.WriteString(d.cfg.Users.Filter)
	b.WriteString("(|")
	esc := ldap.EscapeFilter(username)
	for _, a := range d.cfg.Users.UsernameAttributes {
		b.WriteString("(" + a + "=" + esc + ")")
	}
	b.WriteString("))")
	return b.String()
}

// find looks up the entry a typed username names: errNoEntry for none, errAmbiguous for
// more than one.
func (d *directory) find(ctx context.Context, username string) (*ldapEntry, error) {
	username, err := cleanUsername(username)
	if err != nil {
		return nil, errNoEntry
	}
	var entry *ldapEntry
	err = d.withService(ctx, func(c *ldap.Conn) error {
		req := ldap.NewSearchRequest(d.cfg.Users.BaseDN, d.scope(), ldap.NeverDerefAliases, 2, int(d.cfg.Timeout.D().Seconds()), false,
			d.userFilter(username), d.attributes(), nil)
		res, err := c.Search(req)
		if ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
			return errAmbiguous
		}
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return errNoEntry
		}
		if err != nil {
			return err
		}
		switch len(res.Entries) {
		case 0:
			return errNoEntry
		case 1:
		default:
			return errAmbiguous
		}
		e, err := d.entry(res.Entries[0])
		if err != nil {
			return err
		}
		if d.cfg.SearchesGroups() {
			if e.MemberOf, err = d.groupSearch(c, e); err != nil {
				return err
			}
		}
		entry = e
		return nil
	})
	return entry, err
}

// authenticate binds as the entry with the password, on a connection of its own (never a
// pooled one, which stays the service account's). An empty password is refused here: many
// directories take it as an unauthenticated bind, which succeeds.
func (d *directory) authenticate(ctx context.Context, e *ldapEntry, password string) (bool, error) {
	if password == "" || len(password) > 1024 {
		return false, nil
	}
	release, err := d.acquire(ctx)
	if err != nil {
		return false, err
	}
	defer release()
	c, err := d.dial()
	if err != nil {
		return false, err
	}
	defer c.Close()
	err = c.Bind(e.DN, password)
	switch {
	case err == nil:
		return true, nil
	case ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials):
		return false, nil
	}
	return false, err
}

// entry reads a user entry.
func (d *directory) entry(e *ldap.Entry) (*ldapEntry, error) {
	a := d.cfg.Attributes
	id := stableID(e.GetRawAttributeValue(a.ID), d.cfg.IsActiveDirectory())
	if id == "" {
		return nil, fmt.Errorf("entry %s has no %s", e.DN, a.ID)
	}
	out := &ldapEntry{DN: e.DN, ID: id, Email: strings.ToLower(strings.TrimSpace(e.GetAttributeValue(a.Email))),
		Name: strings.TrimSpace(e.GetAttributeValue(a.Name)), raw: e}
	if !validEmail(out.Email) {
		out.Email = ""
	}
	if uac, err := strconv.ParseInt(e.GetAttributeValue("userAccountControl"), 10, 64); err == nil && uac&0x2 != 0 {
		out.Disabled = true // ACCOUNTDISABLE
	}
	if strings.EqualFold(e.GetAttributeValue("nsAccountLock"), "true") {
		out.Disabled = true
	}
	if d.cfg.Groups.MemberOf != "" {
		out.MemberOf = e.GetAttributeValues(d.cfg.Groups.MemberOf)
	}
	return out, nil
}

// stableID writes an entry's ID attribute as text: Active Directory's objectGUID as a GUID
// (its first three fields little-endian), a printable value as itself, anything else in hex.
func stableID(raw []byte, ad bool) string {
	if len(raw) == 0 {
		return ""
	}
	if ad && len(raw) == 16 {
		b := raw
		return fmt.Sprintf("%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
			b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15])
	}
	if utf8.Valid(raw) && !strings.ContainsFunc(string(raw), unicode.IsControl) {
		return strings.ToLower(string(raw))
	}
	return hex.EncodeToString(raw)
}

// groupSearch lists the DNs of the groups an entry is a member of, by a group search.
func (d *directory) groupSearch(c *ldap.Conn, e *ldapEntry) ([]string, error) {
	g := d.cfg.Groups
	value := e.DN
	if g.MemberUID != "" {
		value = e.raw.GetAttributeValue(g.MemberUID)
		if value == "" {
			return nil, nil
		}
	}
	filter := "(&" + g.Filter + "(" + g.MemberAttribute + "=" + ldap.EscapeFilter(value) + "))"
	res, err := c.SearchWithPaging(ldap.NewSearchRequest(g.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0,
		int(d.cfg.Timeout.D().Seconds()), false, filter, []string{"1.1"}, nil), 500)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(res.Entries))
	for _, ge := range res.Entries {
		out = append(out, ge.DN)
	}
	return out, nil
}

// mappedGroups are the Gatehouse groups an entry's directory groups map to.
func (d *directory) mappedGroups(e *ldapEntry) []string {
	var out []string
	for _, dn := range e.MemberOf {
		if g := d.cfg.GroupFor(dn); g != "" && !slices.Contains(out, g) {
			out = append(out, g)
		}
	}
	slices.Sort(out)
	return out
}

// customAttributes are the Gatehouse attribute values an entry sets (attributes.custom).
func (s *Server) customAttributes(d *directory, e *ldapEntry) Attributes {
	if len(d.cfg.Attributes.Custom) == 0 {
		return nil
	}
	out := Attributes{}
	for name, attr := range d.cfg.Attributes.Custom {
		a := s.cfg().Attribute(name)
		if a == nil {
			continue
		}
		values := e.raw.GetAttributeValues(attr)
		var v any
		switch a.Type {
		case config.AttrStringList:
			v = values
			if values == nil {
				v = []string{}
			}
		case config.AttrBool:
			if len(values) > 0 {
				v = strings.EqualFold(values[0], "true") || values[0] == "1"
			}
		case config.AttrInt:
			if len(values) > 0 {
				if n, err := strconv.ParseInt(values[0], 10, 64); err == nil {
					v = n
				}
			}
		default:
			if len(values) > 0 {
				v = values[0]
			}
		}
		raw, _ := json.Marshal(v) // nil: null, which removes the value
		out[name] = raw
	}
	return out
}

// ---- sign-in -------------------------------------------------------------------------------

// directoryLogin tries the password form's username and password against each directory,
// in order. It reports whether a directory had the entry (and so answered the request);
// when none does, the caller goes on with local accounts.
func (s *Server) directoryLogin(w http.ResponseWriter, r *http.Request, ix *store.Interaction, username, password string, keys []string) bool {
	ctx := r.Context()
	cfg := s.cfg()
	for _, lc := range cfg.LDAP {
		d := s.directoryFor(lc)
		entry, err := d.find(ctx, username)
		if errors.Is(err, errNoEntry) {
			s.metrics.Directory(s.Realm(), lc.ID, "search", "not_found")
			continue
		}
		if err != nil {
			// Unreachable, or ambiguous: this directory can't sign anyone in now. The next one,
			// or a local account, may.
			s.metrics.Directory(s.Realm(), lc.ID, "search", "error")
			s.log.Warn("directory search failed", "directory", lc.ID, "err", err)
			continue
		}
		s.metrics.Directory(s.Realm(), lc.ID, "search", "found")
		s.directoryPassword(w, r, ix, d, entry, password, keys)
		return true
	}
	return false
}

// directoryPassword checks the password of a directory entry and signs its user in.
func (s *Server) directoryPassword(w http.ResponseWriter, r *http.Request, ix *store.Interaction, d *directory, entry *ldapEntry, password string, keys []string) {
	ctx := r.Context()
	existing, err := s.store.IdentityUser(ctx, d.cfg.ID, entry.ID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	fail := func(reason string) {
		ev := store.AuditEvent{Event: "login_failed", ClientID: ix.Params.ClientID, Detail: map[string]any{"method": d.cfg.ID, "reason": reason}}
		if existing != nil {
			ev.UserID = existing.ID
			if reason == "password" {
				s.failed(r, existing, store.ThrottlePassword)
			}
		}
		s.audit(r, ev)
		s.captchaFailure(ctx, config.CaptchaPasswordLogin, keys)
		writeJSON(w, http.StatusUnauthorized, apiError{Error: "invalid_credentials"})
	}
	// The guess is reserved against the account before the bind, as for a local password.
	// (Before the first sign-in there is no account to count against: the directory's own
	// lockout policy, the login rate limit and the captcha are what hold guesses back.)
	if existing != nil && !s.attempt(r, existing.ID, existing.Email) {
		fail("locked")
		return
	}
	ok, err := d.authenticate(ctx, entry, password)
	if err != nil {
		s.metrics.Directory(s.Realm(), d.cfg.ID, "bind", "error")
		s.log.Warn("directory bind failed", "directory", d.cfg.ID, "err", err)
		writeJSON(w, http.StatusServiceUnavailable, apiError{Error: "temporarily_unavailable"})
		return
	}
	if !ok {
		s.metrics.Directory(s.Realm(), d.cfg.ID, "bind", "failure")
		fail("password")
		return
	}
	s.metrics.Directory(s.Realm(), d.cfg.ID, "bind", "success")
	if entry.Disabled {
		fail("directory_disabled")
		return
	}
	u, err := s.directoryAccount(ctx, d, entry, ix.Params.ClientID)
	if err != nil {
		s.log.Error("recording a directory sign-in", "directory", d.cfg.ID, "err", err)
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	if u.Disabled {
		writeJSON(w, http.StatusForbidden, apiError{Error: "access_denied"})
		return
	}
	if err := s.store.SetInteractionDirectory(ctx, ix.IDHash, d.cfg.ID); err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	if methods, enrolled := s.secondFactors(ctx, u); enrolled {
		if err := s.store.SetInteractionPending(ctx, ix.IDHash, u.ID, "pwd"); err != nil {
			writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
			return
		}
		writeJSON(w, http.StatusOK, apiLoginStep{Stage: "mfa", Methods: methods})
		return
	}
	s.store.LoginSucceeded(ctx, u.ID)
	s.loginDone(w, r, ix, u, d.cfg.ID, "pwd")
}

// directoryAccount records a directory sign-in: the user linked to the entry (created at
// the first), its profile, mapped groups and attributes.
func (s *Server) directoryAccount(ctx context.Context, d *directory, e *ldapEntry, clientID string) (*store.User, error) {
	p := &store.Profile{Upstream: d.cfg.ID, Subject: e.ID, Email: e.Email, EmailVerified: d.cfg.TrustEmail && e.Email != "", Name: e.Name}
	u, created, err := s.store.LoginIdentityCreated(ctx, p)
	if err != nil {
		return nil, err
	}
	if created {
		s.auditCtx(ctx, store.AuditEvent{Event: "user_created", ClientID: clientID, UserID: u.ID, Detail: map[string]any{"ldap": d.cfg.ID}})
	}
	if err := s.applyDirectory(ctx, d, u.ID, e, "ldap"); err != nil {
		return nil, err
	}
	return u, nil
}

// applyDirectory makes the user's mapped groups and attributes the entry's.
func (s *Server) applyDirectory(ctx context.Context, d *directory, userID string, e *ldapEntry, by string) error {
	if managed := d.cfg.MappedGroups(); len(managed) > 0 {
		added, removed, err := s.store.SyncGroups(ctx, userID, managed, d.mappedGroups(e))
		if err != nil {
			return err
		}
		for _, g := range added {
			s.auditCtx(ctx, store.AuditEvent{Event: "group_member_added", UserID: userID, Detail: map[string]any{"by": by, "group": g, "directory": d.cfg.ID}})
			s.metrics.DirectoryChange(s.Realm(), d.cfg.ID, "group_added")
		}
		for _, g := range removed {
			s.auditCtx(ctx, store.AuditEvent{Event: "group_member_removed", UserID: userID, Detail: map[string]any{"by": by, "group": g, "directory": d.cfg.ID}})
			s.metrics.DirectoryChange(s.Realm(), d.cfg.ID, "group_removed")
		}
	}
	if attrs := s.customAttributes(d, e); len(attrs) > 0 {
		have, err := s.UserAttributes(ctx, userID)
		if err != nil {
			return err
		}
		changed := Attributes{}
		for name, v := range attrs {
			a := s.cfg().Attribute(name)
			canon, empty, err := a.ParseValue(v)
			if err != nil {
				s.log.Warn("directory attribute not set", "directory", d.cfg.ID, "attribute", name, "err", err)
				continue
			}
			if old, ok := have[name]; (empty && !ok) || (ok && string(old) == string(canon)) {
				continue
			}
			changed[name] = v
		}
		if len(changed) > 0 {
			if err := s.SetUserAttributes(ctx, userID, changed, false, by); err != nil {
				return err
			}
		}
	}
	return nil
}

// passwordOwner says who owns the user's password when it isn't Gatehouse: the error code
// "directory_account" (an LDAP directory checks it) or "provisioned_account" (SCIM
// provisioned the account and scim.local_passwords is off: the provider decides how it
// signs in). "" when the account may have a Gatehouse password.
func (s *Server) passwordOwner(ctx context.Context, userID string) string {
	if s.directoryBacked(ctx, userID) {
		return "directory_account"
	}
	if s.scimManaged(ctx, userID) {
		return "provisioned_account"
	}
	return ""
}

// scimManaged reports whether SCIM provisioned the user and scim.local_passwords is off:
// no Gatehouse password, and no email code where the provider signs the account in.
func (s *Server) scimManaged(ctx context.Context, userID string) bool {
	if s.cfg().SCIM.LocalPasswords {
		return false
	}
	ok, err := s.store.IsProvisioned(ctx, userID)
	if err != nil {
		return true // fail closed, as directoryBacked
	}
	return ok
}

// directoryBacked reports whether the user signs in with a directory password: the
// directory owns it, so Gatehouse doesn't set, reset or change one for them.
func (s *Server) directoryBacked(ctx context.Context, userID string) bool {
	ldaps := s.cfg().LDAP
	if len(ldaps) == 0 {
		return false
	}
	ids := make([]string, 0, len(ldaps))
	for _, l := range ldaps {
		ids = append(ids, l.ID)
	}
	ok, err := s.store.HasIdentityAt(ctx, userID, ids)
	if err != nil {
		return true // fail closed: no local password for an account we can't tell about
	}
	return ok
}

// ---- the sync ------------------------------------------------------------------------------

// syncLease is how long a sync run holds its claim.
const syncLease = 30 * time.Minute

// SyncResult is what a sync did.
type SyncResult struct {
	Entries  int `json:"entries"`
	Users    int `json:"users"`
	Disabled int `json:"disabled"`
	Enabled  int `json:"enabled"`
}

// RunDirectorySync runs each directory's sync when it is due, until ctx is done. Every
// instance runs this loop; the database claim lets one of them run each sync.
func (s *Server) RunDirectorySync(ctx context.Context) {
	if !slices.ContainsFunc(s.cfg().LDAP, func(l *config.LDAP) bool { return l.Sync.Interval > 0 }) {
		return
	}
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		for _, l := range s.cfg().LDAP {
			if l.Sync.Interval > 0 {
				if _, err := s.SyncDirectory(ctx, l.ID, false); err != nil && !errors.Is(err, errNotDue) && ctx.Err() == nil {
					s.log.Warn("directory sync failed", "directory", l.ID, "err", err)
				}
			}
		}
		select {
		case <-ctx.Done():
			s.closeDirectories()
			return
		case <-t.C:
		}
	}
}

func (s *Server) closeDirectories() {
	s.ldapMu.Lock()
	defer s.ldapMu.Unlock()
	for _, d := range s.ldapDirs {
		d.close()
	}
}

// errNotDue: the sync isn't due, or another instance is running it.
var errNotDue = errors.New("sync not due or already running")

func syncJob(id string) string { return "ldap_sync:" + id }

// SyncDirectory runs a directory's sync if it is due (or now, with force), unless another
// instance is running it.
func (s *Server) SyncDirectory(ctx context.Context, id string, force bool) (*SyncResult, error) {
	lc := s.cfg().LDAPProvider(id)
	if lc == nil {
		return nil, store.ErrNotFound
	}
	run, err := s.store.ClaimJob(ctx, syncJob(id), lc.Sync.Interval.D(), syncLease, force)
	if err != nil {
		return nil, err
	}
	if run == nil {
		return nil, errNotDue
	}
	res, err := s.syncDirectory(ctx, s.directoryFor(lc))
	var output []byte
	if res != nil {
		output, _ = json.Marshal(res) // what was done, also when it stopped part-way
	}
	if ferr := s.store.FinishJob(context.WithoutCancel(ctx), run, err, output); ferr != nil {
		s.dbWarn("sync outcome not recorded", ferr)
	}
	if err != nil {
		s.metrics.Directory(s.Realm(), id, "sync", "error")
		s.auditCtx(ctx, store.AuditEvent{Event: "directory_sync_failed", Detail: map[string]any{"directory": id, "error": err.Error()}})
		return nil, err
	}
	s.metrics.Directory(s.Realm(), id, "sync", "success")
	s.auditCtx(ctx, store.AuditEvent{Event: "directory_synced", Detail: map[string]any{"directory": id, "entries": res.Entries,
		"users": res.Users, "disabled": res.Disabled, "enabled": res.Enabled}})
	return res, nil
}

func (s *Server) syncDirectory(ctx context.Context, d *directory) (*SyncResult, error) {
	idents, err := s.store.UpstreamIdentities(ctx, d.cfg.ID)
	if err != nil {
		return nil, err
	}
	entries := map[string]*ldapEntry{}
	var groups map[string][]string // with a group search: member value -> group DNs
	err = d.withService(ctx, func(c *ldap.Conn) error {
		req := ldap.NewSearchRequest(d.cfg.Users.BaseDN, d.scope(), ldap.NeverDerefAliases, 0, 0, false, d.cfg.Users.Filter, d.attributes(), nil)
		res, err := c.SearchWithPaging(req, uint32(d.cfg.Sync.PageSize))
		if err != nil {
			return err
		}
		for _, raw := range res.Entries {
			e, err := d.entry(raw)
			if err != nil {
				s.log.Warn("directory entry skipped", "directory", d.cfg.ID, "err", err)
				continue
			}
			entries[e.ID] = e
		}
		if d.cfg.SearchesGroups() && len(d.cfg.Groups.Map) > 0 {
			g := d.cfg.Groups
			res, err := c.SearchWithPaging(ldap.NewSearchRequest(g.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
				g.Filter, []string{g.MemberAttribute}, nil), uint32(d.cfg.Sync.PageSize))
			if err != nil {
				return err
			}
			groups = map[string][]string{}
			for _, ge := range res.Entries {
				if d.cfg.GroupFor(ge.DN) == "" {
					continue
				}
				for _, m := range ge.GetAttributeValues(g.MemberAttribute) {
					key := m
					if g.MemberUID == "" {
						key = config.NormalizeDN(m)
					}
					groups[key] = append(groups[key], ge.DN)
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	// A search that finds nobody while accounts are linked is far likelier a wrong base or
	// filter (or a directory answering oddly) than everyone leaving at once.
	if len(entries) == 0 && len(idents) > 0 {
		return nil, errors.New("the directory search found no entries; nothing was changed")
	}
	res := &SyncResult{Entries: len(entries), Users: len(idents)}
	for _, id := range idents {
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		e := entries[id.UpstreamSub]
		switch {
		case e == nil && d.cfg.Sync.Disables(), e != nil && e.Disabled:
			reason := "missing"
			if e != nil {
				reason = "disabled"
			}
			changed, err := s.store.SetDirectoryDisabled(ctx, id.UserID, d.cfg.ID, true)
			if err != nil {
				return res, err
			}
			if changed {
				res.Disabled++
				s.metrics.DirectoryChange(s.Realm(), d.cfg.ID, "disabled")
				s.deliveries.poke()
				s.auditCtx(ctx, store.AuditEvent{Event: "user_disabled", UserID: id.UserID, Detail: map[string]any{"by": "ldap_sync", "directory": d.cfg.ID, "reason": reason}})
			}
		case e != nil:
			changed, err := s.store.SetDirectoryDisabled(ctx, id.UserID, d.cfg.ID, false)
			if err != nil {
				return res, err
			}
			if changed {
				res.Enabled++
				s.metrics.DirectoryChange(s.Realm(), d.cfg.ID, "enabled")
				s.auditCtx(ctx, store.AuditEvent{Event: "user_enabled", UserID: id.UserID, Detail: map[string]any{"by": "ldap_sync", "directory": d.cfg.ID}})
			}
			if groups != nil {
				key := config.NormalizeDN(e.DN)
				if d.cfg.Groups.MemberUID != "" {
					key = e.raw.GetAttributeValue(d.cfg.Groups.MemberUID)
				}
				e.MemberOf = groups[key]
			}
			if err := s.applyDirectory(ctx, d, id.UserID, e, "ldap_sync"); err != nil && !errors.Is(err, store.ErrNotFound) {
				return res, err
			}
		}
	}
	return res, nil
}

// ---- the admin API -------------------------------------------------------------------------

// DirectoryInfo is a directory as the admin API shows it.
type DirectoryInfo struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	URL          string `json:"url"`
	SyncInterval string `json:"sync_interval,omitempty"`
	// SyncSeconds is the interval in seconds (0: no periodic sync, only on demand).
	SyncSeconds  int64         `json:"sync_interval_seconds"`
	MappedGroups []string      `json:"mapped_groups"`
	Users        int           `json:"users"`
	Sync         directorySync `json:"sync"`
}

// directorySync is a directory's last sync: when, its outcome, what it did, and whether one
// is running now.
type directorySync struct {
	Name       string `json:"name"`
	LastRunAt  int64  `json:"last_run_at,omitempty"`
	LastResult string `json:"last_result,omitempty"` // ok | failed
	LastError  string `json:"last_error,omitempty"`
	Running    bool   `json:"running"`
	// Last is what the last run did (also a failed run's, up to where it stopped), or nil.
	Last *SyncResult `json:"last,omitempty"`
	// NextRunAt is when the periodic sync is next due (0: none, or due now).
	NextRunAt int64 `json:"next_run_at,omitempty"`
}

// Directories lists the realm's directories with their last sync.
func (s *Server) Directories(ctx context.Context) ([]DirectoryInfo, error) {
	out := []DirectoryInfo{}
	for _, l := range s.cfg().LDAP {
		job, err := s.store.Job(ctx, syncJob(l.ID))
		if err != nil {
			return nil, err
		}
		ids, err := s.store.UpstreamIdentities(ctx, l.ID)
		if err != nil {
			return nil, err
		}
		info := DirectoryInfo{ID: l.ID, Name: l.Name, URL: l.URL, MappedGroups: l.MappedGroups(), Users: len(ids),
			Sync: directorySync{Name: job.Name, LastRunAt: job.LastRunAt, LastResult: job.LastResult, LastError: job.LastError, Running: job.Running}}
		if len(job.LastOutput) > 0 {
			var last SyncResult
			if json.Unmarshal(job.LastOutput, &last) == nil {
				info.Sync.Last = &last
			}
		}
		if info.MappedGroups == nil {
			info.MappedGroups = []string{}
		}
		if l.Sync.Interval > 0 {
			info.SyncInterval = l.Sync.Interval.D().String()
			info.SyncSeconds = int64(l.Sync.Interval.D().Seconds())
			if job.LastRunAt > 0 {
				info.Sync.NextRunAt = job.LastRunAt + info.SyncSeconds
			}
		}
		out = append(out, info)
	}
	return out, nil
}

func (s *Server) adminDirectories(w http.ResponseWriter, r *http.Request) {
	out, err := s.Directories(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// adminSyncDirectory runs a directory's sync now and answers with what it did.
func (s *Server) adminSyncDirectory(w http.ResponseWriter, r *http.Request) {
	res, err := s.SyncDirectory(r.Context(), r.PathValue("id"), true)
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
	case errors.Is(err, errNotDue):
		writeJSON(w, http.StatusConflict, apiErrorDesc{Error: "running", Description: "a sync of this directory is running"})
	case err != nil:
		writeJSON(w, http.StatusBadGateway, apiErrorDesc{Error: "sync_failed", Description: err.Error()})
	default:
		writeJSON(w, http.StatusOK, res)
	}
}
