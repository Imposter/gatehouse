package server

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/mail"
	"github.com/Imposter/gatehouse/internal/store"
	"github.com/Imposter/gatehouse/internal/webhooks"
)

// The admin API's user pages, as the console shows them: the user list a page at a time,
// a user's security settings, sign-ins and organizations, and the changes made from there.
// Who may call each is in routes (server.go) and console.go.

// ---- the user list -------------------------------------------------------------------------

// adminMFA is a user's second factors, in the list.
type adminMFA struct {
	TOTP     bool `json:"totp"`
	Passkeys int  `json:"passkeys"`
	// Phone: a verified phone number (a second factor when sms.second_factor is on).
	Phone bool `json:"phone"`
}

// adminUserRow is a user in the list: the user, their factors and their lockout.
type adminUserRow struct {
	*store.User
	MFA adminMFA `json:"mfa"`
	// LockedUntil is when the account's lockout ends (unix seconds), or 0.
	LockedUntil int64 `json:"locked_until"`
}

// adminUserList is a page of the user list.
type adminUserList struct {
	Users []adminUserRow `json:"users"`
	// NextCursor is the cursor parameter for the next page, or "" after the last.
	NextCursor string `json:"next_cursor"`
	// Total is how many users match the filters (on every page).
	Total int64 `json:"total"`
	// Upstreams are the realm's sign-in providers, for the upstream filter (people.go).
	Upstreams []adminUpstream `json:"upstreams"`
}

const (
	userPageDefault = 50
	userPageMax     = 200
)

// adminUsers: GET /admin/api/v1/users?q=&status=&upstream=&limit=&cursor=.
func (s *Server) adminUsers(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := userPageDefault
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			writeJSON(w, http.StatusBadRequest, apiErrorDesc{Error: "invalid_request", Description: "limit must be a positive number"})
			return
		}
		limit = min(n, userPageMax)
	}
	ctx := r.Context()
	page, err := s.store.UsersPage(ctx, store.UserFilter{Query: strings.TrimSpace(q.Get("q")), Status: q.Get("status"),
		Upstream: q.Get("upstream"), Limit: limit, Cursor: q.Get("cursor")})
	switch {
	case errors.Is(err, store.ErrBadCursor):
		writeJSON(w, http.StatusBadRequest, apiErrorDesc{Error: "invalid_cursor", Description: "cursor is not one this API returned"})
		return
	case errors.Is(err, store.ErrBadStatus):
		writeJSON(w, http.StatusBadRequest, apiErrorDesc{Error: "invalid_status", Description: "status is one of active, disabled, locked, unverified"})
		return
	case err != nil:
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	ids := make([]string, len(page.Users))
	for i, u := range page.Users {
		ids[i] = u.ID
	}
	factors, err := s.store.UsersFactors(ctx, ids)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	out := adminUserList{Users: make([]adminUserRow, 0, len(page.Users)), NextCursor: page.NextCursor, Total: page.Total,
		Upstreams: s.adminUpstreams()}
	for _, u := range page.Users {
		f := factors[u.ID]
		out.Users = append(out.Users, adminUserRow{User: u, LockedUntil: f.LockedUntil,
			MFA: adminMFA{TOTP: f.TOTP, Passkeys: f.Passkeys, Phone: u.Phone != "" && u.PhoneVerified}})
	}
	writeJSON(w, http.StatusOK, out)
}

// ---- one user ------------------------------------------------------------------------------

// adminUserDetail is one user as the console shows them.
type adminUserDetail struct {
	User     *store.User      `json:"user"`
	Sessions []*store.Session `json:"sessions"`
	Grants   []*store.Grant   `json:"grants"`
	// Console is the user's console level ("" for none).
	Console       string              `json:"console"`
	Security      adminUserSecurity   `json:"security"`
	Passkeys      []*store.Passkey    `json:"passkeys"`
	Identities    []adminIdentity     `json:"identities"`
	Organizations []adminUserOrg      `json:"organizations"`
	Directory     *adminUserDirectory `json:"directory,omitempty"`
}

// adminUserSecurity is a user's sign-in and second-factor state.
type adminUserSecurity struct {
	// LockedUntil is when the account's lockout ends (unix seconds), or 0.
	LockedUntil int64 `json:"locked_until"`
	// FailedAttempts are the wrong passwords and codes counted toward the lockout in its
	// current window (0 while locked, or with no lockout configured).
	FailedAttempts int  `json:"failed_attempts"`
	HasPassword    bool `json:"has_password"`
	// EmailSignIn: an emailed code signs the user in.
	EmailSignIn bool `json:"email_sign_in"`
	// PasswordOwner is who owns the account's password when Gatehouse doesn't:
	// "directory_account" or "provisioned_account" (else "").
	PasswordOwner     string `json:"password_owner,omitempty"`
	TOTP              bool   `json:"totp"`
	Phone             string `json:"phone"`
	PhoneVerified     bool   `json:"phone_verified"`
	RecoveryCodesLeft int    `json:"recovery_codes_left"`
	Passkeys          int    `json:"passkeys"`
	// SignInMethods counts the ways the user can sign in now (a password, an emailed code,
	// passkeys, linked providers still configured): removing the last one is refused.
	SignInMethods int `json:"sign_in_methods"`
}

// adminIdentity is a provider (or directory) sign-in linked to the user.
type adminIdentity struct {
	ID       string `json:"id"`
	Upstream string `json:"upstream"`
	// Provider is the upstream's display name.
	Provider string `json:"provider"`
	// Subject is the user's ID at the provider.
	Subject string `json:"subject"`
	Email   string `json:"email"`
	// LinkedAt is when it was linked (unix seconds); LastLoginAt its latest sign-in.
	LinkedAt    int64 `json:"linked_at"`
	LastLoginAt int64 `json:"last_login_at"`
	// Directory: an LDAP directory's account (it can't be unlinked).
	Directory bool `json:"directory"`
	// Configured: the provider is still configured (a sign-in with one that isn't counts
	// for nothing, and can always be removed).
	Configured bool `json:"configured"`
}

// adminUserOrg is an organization the user is a member of.
type adminUserOrg struct {
	ID   string `json:"id"`
	Slug string `json:"slug"`
	Name string `json:"name"`
	// Role is the base role (owner, admin or member); Roles the custom roles beside it.
	Role     string   `json:"role"`
	Roles    []string `json:"roles"`
	JoinedAt int64    `json:"joined_at"`
}

// adminUserDirectory says where an account is managed, when that is not Gatehouse.
type adminUserDirectory struct {
	// Kind is "ldap" (a directory's account) or "scim" (provisioned by an identity
	// provider).
	Kind string `json:"kind"`
	// ID is the LDAP directory's id or the SCIM client's id.
	ID string `json:"id"`
}

func (s *Server) adminGetUser(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	u, err := s.store.User(ctx, r.PathValue("id"))
	if err != nil {
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
		return
	}
	out := adminUserDetail{User: u, Sessions: []*store.Session{}, Grants: []*store.Grant{}, Passkeys: []*store.Passkey{},
		Identities: []adminIdentity{}, Organizations: []adminUserOrg{}}
	fail := func() { writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"}) }
	if out.Sessions, err = s.store.UserSessions(ctx, u.ID); err != nil {
		fail()
		return
	}
	if out.Grants, err = s.store.Grants(ctx, store.GrantFilter{UserID: u.ID}); err != nil {
		fail()
		return
	}
	level, _ := s.consoleAccess(ctx, u)
	out.Console = level.String()

	sec := &out.Security
	if sec.LockedUntil, sec.FailedAttempts, err = s.store.LockoutState(ctx, u.ID); err != nil {
		fail()
		return
	}
	_, pwErr := s.store.PasswordHash(ctx, u.ID)
	sec.HasPassword = pwErr == nil
	sec.EmailSignIn = s.signsInByEmail(ctx, u)
	sec.PasswordOwner = s.passwordOwner(ctx, u.ID)
	sec.TOTP = s.hasTOTP(ctx, u.ID)
	sec.Phone, sec.PhoneVerified = u.Phone, u.PhoneVerified
	if sec.RecoveryCodesLeft, err = s.store.RecoveryCodesLeft(ctx, u.ID); err != nil {
		fail()
		return
	}
	if out.Passkeys, err = s.store.Passkeys(ctx, u.ID); err != nil {
		fail()
		return
	}
	sec.Passkeys = len(out.Passkeys)
	if sec.SignInMethods, err = s.usableSignIns(r, u.ID); err != nil {
		fail()
		return
	}
	ids, err := s.store.Identities(ctx, u.ID)
	if err != nil {
		fail()
		return
	}
	for _, id := range ids {
		dir := s.cfg().LDAPProvider(id.Upstream) != nil
		out.Identities = append(out.Identities, adminIdentity{ID: id.ID, Upstream: id.Upstream, Provider: s.signInName(id.Upstream),
			Subject: id.UpstreamSub, Email: id.Email, LinkedAt: id.CreatedAt, LastLoginAt: id.LastLoginAt,
			Directory: dir, Configured: dir || s.cfg().Upstream(id.Upstream) != nil})
		if dir && out.Directory == nil {
			out.Directory = &adminUserDirectory{Kind: "ldap", ID: id.Upstream}
		}
	}
	if out.Directory == nil {
		if p, err := s.store.ProvisionedUser(ctx, u.ID); err == nil {
			out.Directory = &adminUserDirectory{Kind: "scim", ID: p.SCIM.ClientID}
		}
	}
	orgs, err := s.store.UserOrgs(ctx, u.ID)
	if err != nil {
		fail()
		return
	}
	for _, o := range orgs {
		roles := o.Member.Roles
		if roles == nil {
			roles = []string{}
		}
		out.Organizations = append(out.Organizations, adminUserOrg{ID: o.Org.ID, Slug: o.Org.Slug, Name: o.Org.Name,
			Role: o.Member.Role, Roles: roles, JoinedAt: o.Member.CreatedAt})
	}
	if out.Sessions == nil {
		out.Sessions = []*store.Session{}
	}
	if out.Grants == nil {
		out.Grants = []*store.Grant{}
	}
	writeJSON(w, http.StatusOK, out)
}

// adminUserPatch is an admin's edit of a user's profile: each member is changed when
// present.
type adminUserPatch struct {
	Name          *string `json:"name"`
	Email         *string `json:"email"`
	EmailVerified *bool   `json:"email_verified"`
}

// adminUpdateUser: PATCH /admin/api/v1/users/{id}. It answers with the user as they are now.
func (s *Server) adminUpdateUser(w http.ResponseWriter, r *http.Request) {
	var body adminUserPatch
	if !decodeBody(w, r, &body) {
		return
	}
	var fields []string
	if body.Name != nil {
		name := strings.TrimSpace(*body.Name)
		if len(name) > 128 || strings.ContainsAny(name, "\r\n\t") {
			writeJSON(w, http.StatusBadRequest, apiError{Error: "invalid_name"})
			return
		}
		body.Name = &name
		fields = append(fields, "name")
	}
	if body.Email != nil {
		email := strings.ToLower(strings.TrimSpace(*body.Email))
		if !mail.ValidAddress(email) {
			writeJSON(w, http.StatusBadRequest, apiError{Error: "invalid_email"})
			return
		}
		body.Email = &email
		fields = append(fields, "email")
	}
	if body.EmailVerified != nil {
		fields = append(fields, "email_verified")
	}
	ctx := r.Context()
	before, err := s.store.User(ctx, r.PathValue("id"))
	if err != nil {
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
		return
	}
	u, err := s.store.UpdateUser(ctx, before.ID, store.UserChange{Name: body.Name, Email: body.Email, EmailVerified: body.EmailVerified})
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
		return
	case errors.Is(err, store.ErrConflict):
		writeJSON(w, http.StatusConflict, apiError{Error: "email_taken"})
		return
	case err != nil:
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	if fields == nil {
		fields = []string{}
	}
	s.audit(r, store.AuditEvent{Event: "user_updated", UserID: u.ID, Detail: map[string]any{"by": adminBy(r), "fields": fields}})
	if u.Email != before.Email {
		s.audit(r, store.AuditEvent{Event: "email_changed", UserID: u.ID, Detail: map[string]any{"by": adminBy(r)}})
	}
	if u.EmailVerified && !before.EmailVerified {
		s.audit(r, store.AuditEvent{Event: "email_verified", UserID: u.ID, Detail: map[string]any{"by": adminBy(r)}})
	}
	writeJSON(w, http.StatusOK, u)
}

// adminDeletePasskey: DELETE /admin/api/v1/users/{id}/passkeys/{pk}, with the account
// page's rule: not the user's last way to sign in.
func (s *Server) adminDeletePasskey(w http.ResponseWriter, r *http.Request) {
	u, err := s.store.User(r.Context(), r.PathValue("id"))
	if err != nil {
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
		return
	}
	id := r.PathValue("pk")
	if !s.removePasskey(w, r, u.ID, id) {
		return
	}
	s.audit(r, store.AuditEvent{Event: "passkey_removed", UserID: u.ID, Detail: map[string]any{"by": adminBy(r), "passkey": id}})
	w.WriteHeader(http.StatusNoContent)
}

// adminUnlinkIdentity: DELETE /admin/api/v1/users/{id}/identities/{identity}, with the
// account page's rules: not a directory's account, and not the last way to sign in.
func (s *Server) adminUnlinkIdentity(w http.ResponseWriter, r *http.Request) {
	u, err := s.store.User(r.Context(), r.PathValue("id"))
	if err != nil {
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
		return
	}
	upstream, ok := s.unlinkIdentity(w, r, u.ID, r.PathValue("identity"))
	if !ok {
		return
	}
	s.audit(r, store.AuditEvent{Event: "identity_unlinked", UserID: u.ID, Detail: map[string]any{"by": adminBy(r), "upstream": upstream}})
	w.WriteHeader(http.StatusNoContent)
}

// adminSignOut is what ending a user's sessions did.
type adminSignOut struct {
	Sessions int   `json:"sessions"`
	Grants   int64 `json:"grants"`
}

// adminRevokeUserSessions: POST /admin/api/v1/users/{id}/sessions/revoke {"grants": bool}
// ends every session of the user (each client hears it by back-channel logout), and with
// grants every app's access too.
func (s *Server) adminRevokeUserSessions(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Grants bool `json:"grants"`
	}
	if !decodeBody(w, r, &body) {
		return
	}
	ctx := r.Context()
	u, err := s.store.User(ctx, r.PathValue("id"))
	if err != nil {
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
		return
	}
	defer s.deliveries.poke()
	var out adminSignOut
	if out.Sessions, err = s.store.RevokeUserSessions(ctx, u.ID); err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	s.audit(r, store.AuditEvent{Event: "sessions_revoked", UserID: u.ID, Detail: map[string]any{"by": adminBy(r), "sessions": out.Sessions}})
	if body.Grants {
		if out.Grants, err = s.store.CountActiveGrants(ctx, u.ID); err == nil {
			err = s.store.RevokeUserGrants(ctx, u.ID, "revoked_by_admin")
		}
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
			return
		}
		s.audit(r, store.AuditEvent{Event: "grants_revoked", UserID: u.ID, Detail: map[string]any{"by": adminBy(r), "grants": out.Grants}})
	}
	writeJSON(w, http.StatusOK, out)
}

// ---- reference data the console's forms use ---------------------------------------------

// adminAuditEventName is an audit event the log may hold, and the webhook event type it is
// sent as ("" for none).
type adminAuditEventName struct {
	Name        string `json:"name"`
	WebhookType string `json:"webhook_type"`
}

// adminAuditEvents: GET /admin/api/v1/audit/events, every audit event Gatehouse writes.
func (s *Server) adminAuditEvents(w http.ResponseWriter, r *http.Request) {
	names := webhooks.AuditEvents()
	out := make([]adminAuditEventName, 0, len(names))
	for _, n := range names {
		out = append(out, adminAuditEventName{Name: n, WebhookType: webhooks.EventType(n)})
	}
	writeJSON(w, http.StatusOK, struct {
		Events []adminAuditEventName `json:"events"`
	}{out})
}

// adminAttribute is a custom user attribute's definition (attributes: in the config).
type adminAttribute struct {
	Name             string `json:"name"`
	Type             string `json:"type"` // string, bool, int or string_list
	Label            string `json:"label"`
	Description      string `json:"description"`
	UserEditable     bool   `json:"user_editable"`
	RequiredAtSignup bool   `json:"required_at_signup"`
	Pattern          string `json:"pattern"`
	MaxLength        int    `json:"max_length"`
	MaxItems         int    `json:"max_items"`
}

// adminAttributes: GET /admin/api/v1/attributes, the realm's attribute definitions.
func (s *Server) adminAttributes(w http.ResponseWriter, r *http.Request) {
	out := []adminAttribute{}
	for _, a := range s.cfg().Attributes {
		out = append(out, adminAttribute{Name: a.Name, Type: a.Type, Label: a.Label, Description: a.Description,
			UserEditable: a.UserEditable, RequiredAtSignup: a.RequiredAtSignup, Pattern: a.Pattern, MaxLength: a.MaxLength, MaxItems: a.MaxItems})
	}
	writeJSON(w, http.StatusOK, struct {
		Attributes []adminAttribute `json:"attributes"`
	}{out})
}

// ---- grants and clients ------------------------------------------------------------------

// adminGrantRow is a grant in the list, with who and which app it is for.
type adminGrantRow struct {
	*store.Grant
	UserEmail  string `json:"user_email"`
	UserName   string `json:"user_name"`
	ClientName string `json:"client_name"`
	// Active: neither revoked nor expired.
	Active bool `json:"active"`
}

func (s *Server) adminGrants(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	ctx := r.Context()
	grants, err := s.store.Grants(ctx, store.GrantFilter{UserID: q.Get("user_id"), ClientID: q.Get("client_id"), All: q.Get("all") == "true"})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	var ids []string
	for _, g := range grants {
		if !slices.Contains(ids, g.UserID) {
			ids = append(ids, g.UserID)
		}
	}
	users, err := s.store.UsersByID(ctx, ids)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	now := time.Now().Unix()
	out := make([]adminGrantRow, 0, len(grants))
	for _, g := range grants {
		row := adminGrantRow{Grant: g, ClientName: g.ClientID, Active: g.RevokedAt == nil && g.AbsoluteExpiresAt > now}
		if u := users[g.UserID]; u != nil {
			row.UserEmail, row.UserName = u.Email, u.Name
		}
		if c := s.cfg().Client(g.ClientID); c != nil && c.Name != "" {
			row.ClientName = c.Name
		}
		out = append(out, row)
	}
	writeJSON(w, http.StatusOK, struct {
		Grants []adminGrantRow `json:"grants"`
	}{out})
}

// adminClientDetail is one client: the list's fields, and how many active grants it has.
type adminClientDetail struct {
	adminClientItem
	ActiveGrants int64 `json:"active_grants"`
}

func (s *Server) adminGetClient(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	e, err := s.EntityByName(ctx, config.KindClient, r.PathValue("id"))
	if err != nil {
		writeDirectoryError(w, err)
		return
	}
	out := adminClientDetail{adminClientItem: s.clientItem(e)}
	if out.ActiveGrants, err = s.store.CountClientGrants(ctx, e.Name); err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	writeJSON(w, http.StatusOK, out)
}
