package server

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/store"
)

// The admin console (<issuer>/admin/) and the authorization layer it shares with the
// admin API. One set of handlers serves both: a request with an Authorization header is
// the token API (the admin token, which may do everything), any other is the console
// (a signed-in user's session, X-CSRF-Token, the level of the first console rule that
// matches the user, and a recent sign-in for the sensitive changes).

type adminLevel int

const (
	levelNone adminLevel = iota
	levelViewer
	levelOperator
	levelAdmin
)

func (l adminLevel) String() string {
	return [...]string{"", "viewer", "operator", "admin"}[l]
}

// adminCaller is who calls the admin API.
type adminCaller struct {
	token       bool
	user        *store.User
	sess        *store.Session
	level       adminLevel
	impersonate bool // may impersonate users
}

type callerKey struct{}

func callerOf(r *http.Request) *adminCaller {
	c, _ := r.Context().Value(callerKey{}).(*adminCaller)
	if c == nil {
		return &adminCaller{token: true, level: levelAdmin} // (handlers called directly)
	}
	return c
}

// adminBy names the caller in the audit log: "admin" (the token) or "admin:<user ID>".
func adminBy(r *http.Request) string {
	if c := callerOf(r); !c.token && c.user != nil {
		return "admin:" + c.user.ID
	}
	return "admin"
}

// consoleLevels are the console's rules, highest level first.
func consoleLevels(c *config.Console) []struct {
	level adminLevel
	rule  *config.Access
} {
	return []struct {
		level adminLevel
		rule  *config.Access
	}{{levelAdmin, c.Access}, {levelOperator, c.Operators}, {levelViewer, c.Viewers}}
}

// consoleAccess is a user's console level, and whether they may impersonate.
func (s *Server) consoleAccess(ctx context.Context, u *store.User) (adminLevel, bool) {
	c := s.cfg().Console()
	if c == nil || u == nil || u.Disabled {
		return levelNone, false
	}
	p := s.principalOf(ctx, u)
	level := levelNone
	for _, x := range consoleLevels(c) {
		if x.rule != nil && x.rule.Allows(&p.sub) {
			level = x.level
			break
		}
	}
	imp := level != levelNone && c.Impersonation != nil && c.Impersonation.Access.Allows(&p.sub)
	return level, imp
}

func hasMFA(amr string) bool { return slices.Contains(strings.Fields(amr), "mfa") }

// consoleReauthWindow is how recent a sign-in the console's sensitive changes need.
func (s *Server) consoleReauthWindow() time.Duration {
	if c := s.cfg().Console(); c != nil && c.ReauthWindow > 0 {
		return c.ReauthWindow.D()
	}
	return s.cfg().Account.ReauthWindow.D()
}

func (s *Server) consoleRecent(sess *store.Session) bool {
	return time.Since(time.Unix(sess.AuthTime, 0)) <= s.consoleReauthWindow()
}

// consoleCaller authenticates a console request. csrf: the request must carry the
// session's CSRF token (every call but the one that hands it out).
func (s *Server) consoleCaller(w http.ResponseWriter, r *http.Request, csrf bool) (*adminCaller, bool) {
	if s.cfg().Console() == nil {
		w.Header().Set("WWW-Authenticate", `Bearer realm="gatehouse-admin"`)
		writeJSON(w, http.StatusUnauthorized, apiError{Error: "unauthorized"})
		return nil, false
	}
	login := s.cfg().URL("/admin/login")
	sess, user := s.currentSession(r)
	if sess == nil {
		writeJSON(w, http.StatusUnauthorized, apiError{Error: "login_required", LoginURL: login})
		return nil, false
	}
	if sess.ImpersonatorID != "" {
		writeJSON(w, http.StatusForbidden, apiError{Error: "impersonating"})
		return nil, false
	}
	if csrf {
		if !s.checkCSRF(r, sess.CSRF) {
			writeJSON(w, http.StatusForbidden, apiError{Error: "csrf"})
			return nil, false
		}
	} else if !s.sameOrigin(r) {
		writeJSON(w, http.StatusForbidden, apiError{Error: "csrf"})
		return nil, false
	}
	level, imp := s.consoleAccess(r.Context(), user)
	if level == levelNone {
		writeJSON(w, http.StatusForbidden, apiError{Error: "forbidden"})
		return nil, false
	}
	if s.cfg().Console().MFARequired() && !hasMFA(sess.AMR) {
		writeJSON(w, http.StatusForbidden, apiError{Error: "mfa_required", LoginURL: login + "?reauth=1"})
		return nil, false
	}
	return &adminCaller{user: user, sess: sess, level: level, impersonate: imp}, true
}

// sameOrigin: a request from the UI itself (the X-Gatehouse header a cross-site page
// can't send without a preflight, and no cross-site fetch metadata or origin).
func (s *Server) sameOrigin(r *http.Request) bool {
	if r.Header.Get("X-Gatehouse") != "1" {
		return false
	}
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
		return false
	}
	if o := r.Header.Get("Origin"); o != "" && o != s.issuerOrigin() {
		return false
	}
	return true
}

// Route needs.
type adminNeed struct {
	level adminLevel
	// fresh: from the console, a recent sign-in (consoleReauthWindow).
	fresh bool
}

var (
	needView    = adminNeed{level: levelViewer}
	needOperate = adminNeed{level: levelOperator}
	needAdmin   = adminNeed{level: levelAdmin}
	// The sensitive ones.
	needOperateFresh = adminNeed{level: levelOperator, fresh: true}
	needAdminFresh   = adminNeed{level: levelAdmin, fresh: true}
)

// adminRoute authorizes an admin API call: the admin token (everything), or a console
// session at the level the route needs.
func (s *Server) adminRoute(need adminNeed, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var c *adminCaller
		if auth := r.Header.Get("Authorization"); auth != "" {
			token, ok := strings.CutPrefix(auth, "Bearer ")
			if !ok || !s.cfg().AdminCheck(token) {
				w.Header().Set("WWW-Authenticate", `Bearer realm="gatehouse-admin"`)
				writeJSON(w, http.StatusUnauthorized, apiError{Error: "unauthorized"})
				return
			}
			c = &adminCaller{token: true, level: levelAdmin}
		} else {
			var ok bool
			if c, ok = s.consoleCaller(w, r, true); !ok {
				return
			}
			if c.level < need.level {
				writeJSON(w, http.StatusForbidden, apiError{Error: "forbidden"})
				return
			}
			if need.fresh && !s.consoleRecent(c.sess) {
				writeJSON(w, http.StatusUnauthorized, apiError{Error: "reauth_required", LoginURL: s.cfg().URL("/admin/login?reauth=1")})
				return
			}
		}
		h(w, r.WithContext(context.WithValue(r.Context(), callerKey{}, c)))
	}
}

// ---- the console's pages and sign-in ---------------------------------------------------

// handleConsoleLogin signs a user in for the console (reauth=1: again, to confirm it's
// them), and sends them back to it.
func (s *Server) handleConsoleLogin(w http.ResponseWriter, r *http.Request) {
	reauth := r.URL.Query().Get("reauth") == "1"
	if sess, _ := s.currentSession(r); sess != nil && sess.ImpersonatorID == "" && !reauth {
		http.Redirect(w, r, s.cfg().URL("/admin/"), http.StatusSeeOther)
		return
	}
	p := store.AuthParams{ReturnTo: "admin"}
	if reauth {
		p.Prompt = "login"
	}
	id, _, err := s.store.CreateInteraction(r.Context(), "account", p, store.Hash(s.browserID(w, r)), s.cfg().Tokens.InteractionTTL.D())
	if err != nil {
		s.errorPage(w, r, "server_error")
		return
	}
	s.startLogin(w, r, id)
}

// handleConsolePage serves the UI for the console. It is the same bundle as the other
// pages (and the same strict CSP); the app shows the console under /admin/.
func (s *Server) handleConsolePage(w http.ResponseWriter, r *http.Request) {
	if s.cfg().Console() == nil {
		http.NotFound(w, r)
		return
	}
	// Back from an impersonation that has run out: the console's own session again.
	s.restoreAfterImpersonation(w, r)
	s.handleUIPageNamed(w, r, "admin")
}

// ---- console endpoints -----------------------------------------------------------------

// consoleSession is what the console needs first: who is signed in, at which level, and
// the CSRF token its calls carry.
type consoleSession struct {
	User          apiUser `json:"user"`
	Level         string  `json:"level"`
	Impersonate   bool    `json:"impersonate"`
	CSRF          string  `json:"csrf"`
	Realm         string  `json:"realm"`
	Issuer        string  `json:"issuer"`
	RecentAuth    bool    `json:"recent_auth"`
	ReauthURL     string  `json:"reauth_url"`
	AccountURL    string  `json:"account_url"`
	RuntimeConfig bool    `json:"runtime_config"`
	// ConfigFile: clients, resources and roles are changed in the config file.
	ConfigFile bool   `json:"config_file"`
	Theme      string `json:"theme"`
}

func (s *Server) adminConsoleSession(w http.ResponseWriter, r *http.Request) {
	c, ok := s.consoleCaller(w, r, false)
	if !ok {
		return
	}
	cfg := s.cfg()
	writeJSON(w, http.StatusOK, consoleSession{
		User: toAPIUser(c.user), Level: c.level.String(), Impersonate: c.impersonate, CSRF: c.sess.CSRF,
		Realm: cfg.RealmID(), Issuer: cfg.Issuer, RecentAuth: s.consoleRecent(c.sess), ReauthURL: cfg.URL("/admin/login?reauth=1"),
		AccountURL: cfg.URL("/account"), RuntimeConfig: s.base.RuntimeEnabled(), ConfigFile: s.fileWrites(), Theme: cfg.UI.Theme,
	})
}

// adminDashboard is the console's dashboard.
type adminDashboard struct {
	Counts    store.Counts        `json:"counts"`
	Clients   int                 `json:"clients"`
	Resources int                 `json:"resources"`
	Roles     int                 `json:"roles"`
	Outboxes  []outboxHealth      `json:"outboxes"`
	Webhooks  []webhookHealth     `json:"webhooks"`
	Recent    []*store.AuditEvent `json:"recent_audit"`
	// Problems are runtime-defined entities left out of the configuration.
	Problems []entityProblem `json:"problems"`
	// From the audit log, over the last 24 hours: completed sign-ins (each starts a
	// session), the users who signed in, and refused sign-ins.
	Logins24h       int64 `json:"logins_24h"`
	ActiveUsers24h  int64 `json:"active_users_24h"`
	FailedLogins24h int64 `json:"failed_logins_24h"`
}

type outboxHealth struct {
	Queue     string `json:"queue"`
	Pending   int64  `json:"pending"`
	OldestAge int64  `json:"oldest_age_seconds"`
}

type webhookHealth struct {
	ID      string `json:"id"`
	Pending int64  `json:"pending"`
	Failed  int64  `json:"failed"`
}

type entityProblem struct {
	Kind    string `json:"kind"`
	Name    string `json:"name"`
	Problem string `json:"problem"`
}

func (s *Server) adminStats(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	counts, err := s.store.Count(ctx)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	cfg := s.cfg()
	out := adminDashboard{Counts: counts, Clients: len(cfg.Clients), Resources: len(cfg.Resources), Roles: len(cfg.Roles),
		Outboxes: []outboxHealth{}, Webhooks: []webhookHealth{}, Problems: []entityProblem{}}
	now := time.Now().Unix()
	for _, q := range []struct {
		name string
		get  func(context.Context) (store.QueueStats, error)
	}{{"mail", s.store.MailQueue}, {"backchannel", s.store.BackchannelQueue}, {"webhook", s.store.WebhookQueue}} {
		st, err := q.get(ctx)
		if err != nil {
			continue
		}
		h := outboxHealth{Queue: q.name, Pending: st.Pending}
		if st.OldestCreated > 0 {
			h.OldestAge = now - st.OldestCreated
		}
		out.Outboxes = append(out.Outboxes, h)
	}
	for _, h := range cfg.Webhooks {
		p, _ := s.store.CountWebhookDeliveries(ctx, h.ID, "pending")
		f, _ := s.store.CountWebhookDeliveries(ctx, h.ID, "failed")
		out.Webhooks = append(out.Webhooks, webhookHealth{ID: h.ID, Pending: p, Failed: f})
	}
	day := now - 86400
	if out.Logins24h, out.ActiveUsers24h, err = s.store.CountAudit(ctx, "login", day); err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	if out.FailedLogins24h, _, err = s.store.CountAudit(ctx, "login_failed", day); err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	if out.Recent, err = s.store.AuditPage(ctx, store.AuditFilter{Limit: 10}); err != nil || out.Recent == nil {
		out.Recent = []*store.AuditEvent{}
	}
	s.runtime.mu.Lock()
	for _, p := range s.runtime.problems {
		out.Problems = append(out.Problems, entityProblem{p.Kind, p.Name, p.Err.Error()})
	}
	s.runtime.mu.Unlock()
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) adminRevokeUserSession(w http.ResponseWriter, r *http.Request) {
	userID := r.PathValue("id")
	changed, err := s.store.RevokeSession(r.Context(), r.PathValue("session"), userID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	if !changed {
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
		return
	}
	s.deliveries.poke()
	s.audit(r, store.AuditEvent{Event: "session_revoked", UserID: userID, Detail: map[string]any{"by": adminBy(r)}})
	w.WriteHeader(http.StatusNoContent)
}

// adminAuditPage lists audit events: newest first, filtered by event, user, client, IP
// address and time, a page at a time (before: the ID of the last event of the page before).
func (s *Server) adminAuditPage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	f := store.AuditFilter{Event: q.Get("event"), UserID: q.Get("user_id"), ClientID: q.Get("client_id"), IP: q.Get("ip"), Limit: limit}
	for _, p := range []struct {
		name string
		v    *int64
	}{{"before", &f.Before}, {"since", &f.Since}, {"until", &f.Until}} {
		if raw := q.Get(p.name); raw != "" {
			n, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || n < 0 {
				writeJSON(w, http.StatusBadRequest, apiErrorDesc{Error: "invalid_request", Description: p.name + " must be a number"})
				return
			}
			*p.v = n
		}
	}
	events, err := s.store.AuditPage(r.Context(), f)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	if events == nil {
		events = []*store.AuditEvent{}
	}
	out := adminAuditList{Events: events}
	if len(events) == limit {
		out.NextBefore = events[len(events)-1].ID
	}
	writeJSON(w, http.StatusOK, out)
}

// adminAuditList is a page of the audit log.
type adminAuditList struct {
	Events []*store.AuditEvent `json:"events"`
	// NextBefore is the before parameter for the next page (0: this page is the last).
	NextBefore int64 `json:"next_before"`
}

// ---- clients, resources and roles -------------------------------------------------------

// adminClientItem is a client in the list: the summary the API always had, its source,
// and its definition.
type adminClientItem struct {
	ID           string   `json:"client_id"`
	Name         string   `json:"name"`
	Public       bool     `json:"public"`
	RedirectURIs []string `json:"redirect_uris"`
	FirstParty   bool     `json:"first_party"`
	*Entity
}

func (s *Server) adminClients(w http.ResponseWriter, r *http.Request) {
	ents, err := s.Entities(r.Context(), config.KindClient)
	if err != nil {
		writeDirectoryError(w, err)
		return
	}
	counts, err := s.store.CountActiveGrantsByClient(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	list := []adminClientDetail{}
	for _, e := range ents {
		list = append(list, adminClientDetail{adminClientItem: s.clientItem(e), ActiveGrants: counts[e.Name]})
	}
	writeJSON(w, http.StatusOK, struct {
		Clients []adminClientDetail `json:"clients"`
	}{list})
}

// clientItem is a client's summary, from its entity and (when it is in use) its
// configuration.
func (s *Server) clientItem(e *Entity) adminClientItem {
	item := adminClientItem{ID: e.Name, Name: e.Name, Entity: e}
	if c := s.cfg().Client(e.Name); c != nil {
		item.Name, item.Public, item.RedirectURIs, item.FirstParty = c.Name, c.Public(), c.RedirectURIs, c.FirstParty
	}
	if item.RedirectURIs == nil {
		item.RedirectURIs = []string{}
	}
	return item
}

func (s *Server) adminEntities(kind, field string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ents, err := s.Entities(r.Context(), kind)
		if err != nil {
			writeDirectoryError(w, err)
			return
		}
		switch field {
		case "resources":
			writeJSON(w, http.StatusOK, struct {
				Resources []*Entity `json:"resources"`
			}{ents})
		default:
			writeJSON(w, http.StatusOK, struct {
				Roles []*Entity `json:"roles"`
			}{ents})
		}
	}
}

// entityKey is the entity a request is about: a path value, or (resources, whose names
// are URLs) the url query parameter.
func entityKey(r *http.Request, kind string) string {
	if kind == config.KindResource {
		return r.URL.Query().Get("url")
	}
	if kind == config.KindClient {
		return r.PathValue("id")
	}
	return r.PathValue("name")
}

func (s *Server) adminGetEntity(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		e, err := s.EntityByName(r.Context(), kind, entityKey(r, kind))
		if err != nil {
			writeDirectoryError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, e)
	}
}

func readSpec(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err != nil || len(raw) == 0 {
		writeJSON(w, http.StatusBadRequest, apiError{Error: "invalid_request"})
		return nil, false
	}
	return raw, true
}

func (s *Server) adminPutEntity(kind string, create bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		raw, ok := readSpec(w, r)
		if !ok {
			return
		}
		name := ""
		if !create || kind == config.KindRole {
			name = entityKey(r, kind)
		}
		out, err := s.PutEntity(r.Context(), kind, name, raw, create, adminBy(r))
		if err != nil {
			writeDirectoryError(w, err)
			return
		}
		status := http.StatusOK
		if create {
			status = http.StatusCreated
		}
		writeJSON(w, status, out)
	}
}

func (s *Server) adminDeleteEntity(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := s.DeleteEntity(r.Context(), kind, entityKey(r, kind), adminBy(r)); err != nil {
			writeDirectoryError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) adminRotateSecret(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		out, err := s.RotateEntitySecret(r.Context(), kind, entityKey(r, kind), adminBy(r))
		if err != nil {
			writeDirectoryError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, out)
	}
}

// ---- settings -----------------------------------------------------------------------

// secretKey are the settings whose values the settings view never shows.
var secretKey = regexp.MustCompile(`(?i)(secret|password|token_hash|token_file|private|_key$|^key$)`)

// adminSettings is the realm's effective configuration as YAML (the config file's
// settings with their defaults filled in), secrets redacted.
func (s *Server) adminSettings(w http.ResponseWriter, r *http.Request) {
	raw, err := yaml.Marshal(s.base)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	// The document's own shape, walked as YAML nodes: any setting can hold a secret.
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	redactNode(&doc)
	out, _ := yaml.Marshal(&doc)
	writeJSON(w, http.StatusOK, struct {
		Realm string `json:"realm"`
		YAML  string `json:"yaml"`
	}{s.cfg().RealmID(), string(out)})
}

func redactNode(n *yaml.Node) {
	if n.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			if v.Kind == yaml.ScalarNode && v.Value != "" && secretKey.MatchString(k.Value) {
				v.Value, v.Tag, v.Style = "[redacted]", "!!str", 0
				continue
			}
			if v.Kind == yaml.ScalarNode && strings.Contains(v.Value, "://") {
				v.Value = redactUserinfo(v.Value)
			}
			redactNode(v)
		}
		return
	}
	for _, c := range n.Content {
		redactNode(c)
	}
}

// redactUserinfo removes a password from a URL (a database or Redis URL).
func redactUserinfo(s string) string {
	u, err := url.Parse(s)
	if err != nil || u.User == nil {
		return s
	}
	if _, has := u.User.Password(); has {
		u.User = url.UserPassword(u.User.Username(), "redacted")
	}
	return u.String()
}
