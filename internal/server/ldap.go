package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/ldapdir"
	"github.com/Imposter/gatehouse/internal/store"
)

// LDAP and Active Directory: sign-in with the password form against a directory (bind as
// the user's entry), accounts linked by the entry's stable ID, and the periodic sync that
// disables accounts whose entry is gone or disabled and keeps mapped groups' membership.
// Talking to the directory is in internal/ldapdir.

// directoryFor returns a provider's connections (made on first use).
func (s *Server) directoryFor(c *config.LDAP) *ldapdir.Directory {
	s.ldapMu.Lock()
	defer s.ldapMu.Unlock()
	if s.ldapDirs == nil {
		s.ldapDirs = map[string]*ldapdir.Directory{}
	}
	if d := s.ldapDirs[c.ID]; d != nil && d.Config == c {
		return d
	}
	d := ldapdir.New(c)
	s.ldapDirs[c.ID] = d
	return d
}

// customAttributes are the Gatehouse attribute values an entry sets (attributes.custom).
func (s *Server) customAttributes(d *ldapdir.Directory, e *ldapdir.Entry) Attributes {
	if len(d.Config.Attributes.Custom) == 0 {
		return nil
	}
	out := Attributes{}
	for name, attr := range d.Config.Attributes.Custom {
		a := s.cfg().Attribute(name)
		if a == nil {
			continue
		}
		values := e.Values(attr)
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
		entry, err := d.Find(ctx, username)
		if errors.Is(err, ldapdir.ErrNoEntry) {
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
func (s *Server) directoryPassword(w http.ResponseWriter, r *http.Request, ix *store.Interaction, d *ldapdir.Directory, entry *ldapdir.Entry, password string, keys []string) {
	ctx := r.Context()
	existing, err := s.store.IdentityUser(ctx, d.Config.ID, entry.ID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	fail := func(reason string) {
		ev := store.AuditEvent{Event: "login_failed", ClientID: ix.Params.ClientID, Detail: map[string]any{"method": d.Config.ID, "reason": reason}}
		if existing != nil {
			ev.UserID = existing.ID
			if reason == "password" {
				s.wrongPassword(r, existing)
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
	ok, err := d.Authenticate(ctx, entry, password)
	if err != nil {
		s.metrics.Directory(s.Realm(), d.Config.ID, "bind", "error")
		s.log.Warn("directory bind failed", "directory", d.Config.ID, "err", err)
		writeJSON(w, http.StatusServiceUnavailable, apiError{Error: "temporarily_unavailable"})
		return
	}
	if !ok {
		s.metrics.Directory(s.Realm(), d.Config.ID, "bind", "failure")
		fail("password")
		return
	}
	s.metrics.Directory(s.Realm(), d.Config.ID, "bind", "success")
	if entry.Disabled {
		fail("directory_disabled")
		return
	}
	u, err := s.directoryAccount(ctx, d, entry, ix.Params.ClientID)
	if err != nil {
		s.log.Error("recording a directory sign-in", "directory", d.Config.ID, "err", err)
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	if u.Disabled {
		writeJSON(w, http.StatusForbidden, apiError{Error: "access_denied"})
		return
	}
	if err := s.store.SetInteractionDirectory(ctx, ix.IDHash, d.Config.ID); err != nil {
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
	s.loginDone(w, r, ix, u, d.Config.ID, "pwd")
}

// directoryAccount records a directory sign-in: the user linked to the entry (created at
// the first), its profile, mapped groups and attributes.
func (s *Server) directoryAccount(ctx context.Context, d *ldapdir.Directory, e *ldapdir.Entry, clientID string) (*store.User, error) {
	p := &store.Profile{Upstream: d.Config.ID, Subject: e.ID, Email: e.Email, EmailVerified: d.Config.TrustEmail && e.Email != "", Name: e.Name}
	u, created, err := s.store.LoginIdentityCreated(ctx, p)
	if err != nil {
		return nil, err
	}
	if created {
		s.auditCtx(ctx, store.AuditEvent{Event: "user_created", ClientID: clientID, UserID: u.ID, Detail: map[string]any{"ldap": d.Config.ID}})
	}
	if err := s.applyDirectory(ctx, d, u.ID, e, "ldap"); err != nil {
		return nil, err
	}
	return u, nil
}

// applyDirectory makes the user's mapped groups and attributes the entry's.
func (s *Server) applyDirectory(ctx context.Context, d *ldapdir.Directory, userID string, e *ldapdir.Entry, by string) error {
	if managed := d.Config.MappedGroups(); len(managed) > 0 {
		added, removed, err := s.store.SyncGroups(ctx, userID, managed, d.MappedGroups(e))
		if err != nil {
			return err
		}
		for _, g := range added {
			s.auditCtx(ctx, store.AuditEvent{Event: "group_member_added", UserID: userID, Detail: map[string]any{"by": by, "group": g, "directory": d.Config.ID}})
			s.metrics.DirectoryChange(s.Realm(), d.Config.ID, "group_added")
		}
		for _, g := range removed {
			s.auditCtx(ctx, store.AuditEvent{Event: "group_member_removed", UserID: userID, Detail: map[string]any{"by": by, "group": g, "directory": d.Config.ID}})
			s.metrics.DirectoryChange(s.Realm(), d.Config.ID, "group_removed")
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
				s.log.Warn("directory attribute not set", "directory", d.Config.ID, "attribute", name, "err", err)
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

// password.Owner says who owns the user's password when it isn't Gatehouse: the error code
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
		d.Close()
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

func (s *Server) syncDirectory(ctx context.Context, d *ldapdir.Directory) (*SyncResult, error) {
	idents, err := s.store.UpstreamIdentities(ctx, d.Config.ID)
	if err != nil {
		return nil, err
	}
	entries, skipped, err := d.All(ctx)
	for _, why := range skipped {
		s.log.Warn("directory entry skipped", "directory", d.Config.ID, "err", why)
	}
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
		case e == nil && d.Config.Sync.Disables(), e != nil && e.Disabled:
			reason := "missing"
			if e != nil {
				reason = "disabled"
			}
			changed, err := s.store.SetDirectoryDisabled(ctx, id.UserID, d.Config.ID, true)
			if err != nil {
				return res, err
			}
			if changed {
				res.Disabled++
				s.metrics.DirectoryChange(s.Realm(), d.Config.ID, "disabled")
				s.deliveries.poke()
				s.auditCtx(ctx, store.AuditEvent{Event: "user_disabled", UserID: id.UserID, Detail: map[string]any{"by": "ldap_sync", "directory": d.Config.ID, "reason": reason}})
			}
		case e != nil:
			changed, err := s.store.SetDirectoryDisabled(ctx, id.UserID, d.Config.ID, false)
			if err != nil {
				return res, err
			}
			if changed {
				res.Enabled++
				s.metrics.DirectoryChange(s.Realm(), d.Config.ID, "enabled")
				s.auditCtx(ctx, store.AuditEvent{Event: "user_enabled", UserID: id.UserID, Detail: map[string]any{"by": "ldap_sync", "directory": d.Config.ID}})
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
