package server

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/mail"
	"github.com/Imposter/gatehouse/internal/store"
)

// Organizations: business customers within a realm. Realm admins manage them through the
// admin API and CLI; an organization's owners and admins manage its members and
// invitations on the account page. A sign-in for a client with an organization setting is
// for one of the user's organizations, which its tokens name.

var orgSlugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

var domainRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$`)

func (s *Server) orgsOn() error {
	if !s.cfg().Organizations.Enabled {
		return refused(http.StatusNotFound, "not_found", "organizations are not enabled (organizations.enabled)")
	}
	return nil
}

// cleanDomains lowercases and checks email domains.
func cleanDomains(in []string) ([]string, error) {
	out := []string{}
	for _, d := range in {
		d = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(d), "@"))
		if !domainRe.MatchString(d) || len(d) > 253 {
			return nil, refused(http.StatusBadRequest, "invalid_domain", "not a domain: "+d)
		}
		if !slices.Contains(out, d) {
			out = append(out, d)
		}
	}
	return out, nil
}

func (s *Server) checkOrgUpstream(up string) error {
	if up != "" && s.cfg().Upstream(up) == nil {
		return refused(http.StatusBadRequest, "unknown_upstream", "upstream "+up+" is not configured")
	}
	return nil
}

// checkOrgRoles checks a membership's base role and custom roles.
func (s *Server) checkOrgRoles(role string, roles []string) ([]string, error) {
	if role != config.OrgOwner && role != config.OrgAdmin && role != config.OrgMember {
		return nil, refused(http.StatusBadRequest, "invalid_role", "the role is owner, admin or member")
	}
	out := []string{}
	for _, r := range roles {
		if r == config.OrgOwner || r == config.OrgAdmin || r == config.OrgMember || !s.cfg().OrgRole(r) {
			return nil, refused(http.StatusBadRequest, "invalid_role", "no custom organization role "+r+" is configured")
		}
		if !slices.Contains(out, r) {
			out = append(out, r)
		}
	}
	slices.Sort(out)
	return out, nil
}

// OrgSpec is an organization as an admin creates it.
type OrgSpec struct {
	Name     string   `json:"name"`
	Slug     string   `json:"slug"`
	Domains  []string `json:"domains"`
	Upstream string   `json:"upstream"`
}

// CreateOrg adds an organization.
func (s *Server) CreateOrg(ctx context.Context, spec OrgSpec, by string) (*store.Organization, error) {
	if err := s.orgsOn(); err != nil {
		return nil, err
	}
	spec.Name = strings.TrimSpace(spec.Name)
	if spec.Name == "" || len(spec.Name) > 128 {
		return nil, refused(http.StatusBadRequest, "invalid_request", "an organization needs a name (up to 128 characters)")
	}
	if !orgSlugRe.MatchString(spec.Slug) {
		return nil, refused(http.StatusBadRequest, "invalid_slug", "a slug is lowercase letters, digits and - (up to 63)")
	}
	domains, err := cleanDomains(spec.Domains)
	if err != nil {
		return nil, err
	}
	if err := s.checkOrgUpstream(spec.Upstream); err != nil {
		return nil, err
	}
	o := &store.Organization{Name: spec.Name, Slug: spec.Slug, Domains: domains, Upstream: spec.Upstream}
	if err := s.store.CreateOrg(ctx, o); err != nil {
		return nil, err
	}
	s.auditCtx(ctx, store.AuditEvent{Event: "org_created", Detail: map[string]any{"by": by, "org": o.ID, "slug": o.Slug}})
	return o, nil
}

// OrgUpdate is what an admin changes about an organization: the members present.
type OrgUpdate struct {
	Name     *string   `json:"name"`
	Domains  *[]string `json:"domains"`
	Upstream *string   `json:"upstream"`
}

// UpdateOrg changes an organization (by ID or slug).
func (s *Server) UpdateOrg(ctx context.Context, idOrSlug string, c OrgUpdate, by string) (*store.Organization, error) {
	o, err := s.org(ctx, idOrSlug)
	if err != nil {
		return nil, err
	}
	ch := store.OrgChange{Upstream: c.Upstream}
	if c.Name != nil {
		n := strings.TrimSpace(*c.Name)
		if n == "" || len(n) > 128 {
			return nil, refused(http.StatusBadRequest, "invalid_request", "an organization needs a name (up to 128 characters)")
		}
		ch.Name = &n
	}
	if c.Domains != nil {
		d, err := cleanDomains(*c.Domains)
		if err != nil {
			return nil, err
		}
		ch.Domains = &d
	}
	if c.Upstream != nil {
		if err := s.checkOrgUpstream(*c.Upstream); err != nil {
			return nil, err
		}
	}
	o, err = s.store.UpdateOrg(ctx, o.ID, ch)
	if err != nil {
		return nil, err
	}
	s.auditCtx(ctx, store.AuditEvent{Event: "org_updated", Detail: map[string]any{"by": by, "org": o.ID}})
	return o, nil
}

// org finds an organization by ID or slug.
func (s *Server) org(ctx context.Context, idOrSlug string) (*store.Organization, error) {
	if err := s.orgsOn(); err != nil {
		return nil, err
	}
	return s.store.Org(ctx, idOrSlug)
}

// Org returns an organization by ID or slug.
func (s *Server) Org(ctx context.Context, idOrSlug string) (*store.Organization, error) {
	return s.org(ctx, idOrSlug)
}

// Orgs lists the realm's organizations.
func (s *Server) Orgs(ctx context.Context) ([]*store.Organization, error) {
	if err := s.orgsOn(); err != nil {
		return nil, err
	}
	return s.store.Orgs(ctx)
}

// DeleteOrg removes an organization with its memberships and invitations.
func (s *Server) DeleteOrg(ctx context.Context, idOrSlug, by string) error {
	o, err := s.org(ctx, idOrSlug)
	if err != nil {
		return err
	}
	if err := s.store.DeleteOrg(ctx, o.ID); err != nil {
		return err
	}
	s.auditCtx(ctx, store.AuditEvent{Event: "org_deleted", Detail: map[string]any{"by": by, "org": o.ID, "slug": o.Slug}})
	return nil
}

// OrgMemberView is a member as the admin API, CLI and account page show it.
type OrgMemberView struct {
	User  apiUser  `json:"user"`
	Role  string   `json:"role"`
	Roles []string `json:"roles"`
	// JoinedAt is when the user became a member (unix seconds).
	JoinedAt int64 `json:"joined_at"`
}

// OrgMembers lists an organization's members.
func (s *Server) OrgMembers(ctx context.Context, idOrSlug string) ([]OrgMemberView, error) {
	o, err := s.org(ctx, idOrSlug)
	if err != nil {
		return nil, err
	}
	list, err := s.store.OrgMembers(ctx, o.ID)
	if err != nil {
		return nil, err
	}
	out := []OrgMemberView{}
	for _, m := range list {
		out = append(out, OrgMemberView{User: toAPIUser(m.User), Role: m.Role, Roles: nonNil(m.Roles), JoinedAt: m.CreatedAt})
	}
	return out, nil
}

// SetOrgMember adds a user to an organization or changes their roles.
func (s *Server) SetOrgMember(ctx context.Context, idOrSlug, userID, role string, roles []string, by string) error {
	o, err := s.org(ctx, idOrSlug)
	if err != nil {
		return err
	}
	if roles, err = s.checkOrgRoles(role, roles); err != nil {
		return err
	}
	if err := s.store.SetOrgMember(ctx, o.ID, userID, role, roles); err != nil {
		return err
	}
	s.auditCtx(ctx, store.AuditEvent{Event: "org_member_set", UserID: userID, Detail: map[string]any{"by": by, "org": o.ID, "role": role, "roles": roles}})
	return nil
}

// RemoveOrgMember takes a user out of an organization.
func (s *Server) RemoveOrgMember(ctx context.Context, idOrSlug, userID, by string) error {
	o, err := s.org(ctx, idOrSlug)
	if err != nil {
		return err
	}
	removed, err := s.store.RemoveOrgMember(ctx, o.ID, userID)
	if err != nil {
		return err
	}
	if !removed {
		return store.ErrNotFound
	}
	s.auditCtx(ctx, store.AuditEvent{Event: "org_member_removed", UserID: userID, Detail: map[string]any{"by": by, "org": o.ID}})
	return nil
}

// OrgInvitation answers an invitation: whether it was emailed, and where the invitee
// accepts it (their account page, signed in with the invited address).
type OrgInvitation struct {
	Invite  *store.OrgInvite `json:"invitation"`
	Link    string           `json:"link"`
	Emailed bool             `json:"emailed"`
}

// InviteToOrg invites an email address into an organization. r is the account page's
// request for an invitation from an organization admin (its mail counts against the hourly
// limits), nil for a realm admin's; invitedBy is the inviting user's ID, if any.
func (s *Server) InviteToOrg(ctx context.Context, r *http.Request, idOrSlug, email, role string, roles []string, invitedBy, by string) (*OrgInvitation, error) {
	o, err := s.org(ctx, idOrSlug)
	if err != nil {
		return nil, err
	}
	email = strings.ToLower(strings.TrimSpace(email))
	if !mail.ValidAddress(email) {
		return nil, refused(http.StatusBadRequest, "invalid_email", "not an email address")
	}
	if roles, err = s.checkOrgRoles(role, roles); err != nil {
		return nil, err
	}
	inv := &store.OrgInvite{OrgID: o.ID, Email: email, Role: role, Roles: roles, InvitedBy: invitedBy}
	ttl := s.cfg().Local.InviteTTL.D()
	if err := s.store.CreateOrgInvite(ctx, inv, ttl); err != nil {
		return nil, err
	}
	s.auditCtx(ctx, store.AuditEvent{Event: "org_invited", UserID: invitedBy, Detail: map[string]any{"by": by, "org": o.ID, "invitation": inv.ID, "role": role}})
	out := &OrgInvitation{Invite: inv, Link: s.cfg().URL("/account")}
	if s.mailer != nil && (r == nil || s.reserveMail(r, mailRequested, email, "")) {
		m := s.mailText(nil, nil) // the realm's default language: the invitee's isn't known
		err := s.queueMail(ctx, email, letter{
			text:     m,
			Subject:  m.T("mail.org_invite.subject", "org", o.Name),
			Intro:    m.T("mail.org_invite.intro", "org", o.Name, "email", email),
			Action:   m.T("mail.org_invite.action"),
			Link:     out.Link,
			Note:     m.T("mail.org_invite.note", "duration", m.duration(ttl)),
			ValidFor: ttl,
		})
		if err != nil {
			s.log.Error("queueing email failed", "err", err)
		}
		out.Emailed = err == nil
	}
	return out, nil
}

// OrgInvites lists an organization's pending invitations.
func (s *Server) OrgInvites(ctx context.Context, idOrSlug string) ([]*store.OrgInvite, error) {
	o, err := s.org(ctx, idOrSlug)
	if err != nil {
		return nil, err
	}
	return s.store.OrgInvites(ctx, o.ID)
}

// RevokeOrgInvite withdraws an invitation.
func (s *Server) RevokeOrgInvite(ctx context.Context, idOrSlug, inviteID, by string) error {
	o, err := s.org(ctx, idOrSlug)
	if err != nil {
		return err
	}
	ok, err := s.store.DeleteOrgInvite(ctx, o.ID, inviteID)
	if err != nil {
		return err
	}
	if !ok {
		return store.ErrNotFound
	}
	s.auditCtx(ctx, store.AuditEvent{Event: "org_invitation_revoked", Detail: map[string]any{"by": by, "org": o.ID, "invitation": inviteID}})
	return nil
}

// ---- views -----------------------------------------------------------------------------

// apiOrg is an organization as the UI shows it.
type apiOrg struct {
	ID   string `json:"id"`
	Slug string `json:"slug"`
	Name string `json:"name"`
}

func toAPIOrg(o *store.Organization) apiOrg { return apiOrg{ID: o.ID, Slug: o.Slug, Name: o.Name} }

// OrgMembershipView is one of a user's memberships.
type OrgMembershipView struct {
	Org   apiOrg   `json:"organization"`
	Role  string   `json:"role"`
	Roles []string `json:"roles"`
	// Manage: the user may manage the organization's members (an owner or admin).
	Manage bool `json:"manage"`
}

func orgMembershipView(o *store.UserOrg) OrgMembershipView {
	r := o.Member.Role
	return OrgMembershipView{Org: toAPIOrg(o.Org), Role: r, Roles: nonNil(o.Member.Roles), Manage: r == config.OrgOwner || r == config.OrgAdmin}
}

// ---- the authorization request -------------------------------------------------------

// chooseOrg picks the organization a sign-in for the client is for: the one the request
// names, the user's only one, or none. pick: the user must choose among theirs. denied
// says why the user can't sign in (not a member of the organization asked for, or of
// any when the client requires one).
func (s *Server) chooseOrg(ctx context.Context, cl *client, p *store.AuthParams, u *store.User) (orgID string, pick bool, denied string) {
	mode := cl.orgMode()
	if mode == "" || !s.cfg().Organizations.Enabled {
		return "", false, ""
	}
	if p.Organization != "" {
		o, err := s.store.Org(ctx, p.Organization)
		if err == nil {
			if _, err := s.store.OrgMembership(ctx, o.ID, u.ID); err == nil {
				return o.ID, false, ""
			}
		}
		return "", false, "this account is not a member of that organization"
	}
	if mode != config.OrgRequired && !slices.Contains(p.Scopes, "organization") {
		return "", false, ""
	}
	orgs, err := s.store.UserOrgs(ctx, u.ID)
	if err != nil {
		return "", false, "server_error"
	}
	switch len(orgs) {
	case 0:
		if mode == config.OrgRequired {
			return "", false, "this account is not a member of any organization"
		}
		return "", false, ""
	case 1:
		return orgs[0].Org.ID, false, ""
	}
	return "", true, ""
}

// orgDecision is what the organization side of a sign-in comes to. The zero value: no
// organization, go on.
type orgDecision struct {
	orgID    string // the organization it is for
	pick     bool   // the user must choose one
	denied   string // why the user can't sign in
	provider string // the organization's upstream, which the user must sign in through first
	failed   bool   // a database error
}

// decideOrg settles the organization of a sign-in of u through signedInWith (a session's
// upstream), and checks that the user signed in the way the organization requires.
func (s *Server) decideOrg(ctx context.Context, cl *client, p *store.AuthParams, u *store.User, signedInWith string) orgDecision {
	d := orgDecision{orgID: p.OrgID}
	if d.orgID == "" {
		orgID, pick, denied := s.chooseOrg(ctx, cl, p, u)
		switch {
		case denied == "server_error":
			return orgDecision{failed: true}
		case denied != "":
			return orgDecision{denied: denied}
		case pick:
			return orgDecision{pick: true}
		case orgID == "":
			return orgDecision{}
		}
		d.orgID = orgID
	}
	o, err := s.store.Org(ctx, d.orgID)
	if err != nil || o.ID != d.orgID {
		return orgDecision{denied: "the organization no longer exists"}
	}
	if _, err := s.store.OrgMembership(ctx, o.ID, u.ID); err != nil {
		return orgDecision{denied: "this account is not a member of that organization"}
	}
	// The organization's members sign in through its provider: anyone else signs in again.
	if o.Upstream != "" && signedInWith != o.Upstream && s.cfg().Upstream(o.Upstream) != nil {
		d.provider = o.Upstream
	}
	return d
}

// orgDenied records a sign-in refused for its organization.
func (s *Server) orgDenied(r *http.Request, cl *client, u *store.User) {
	s.audit(r, store.AuditEvent{Event: "login_denied", ClientID: cl.ID, UserID: u.ID, Detail: map[string]any{"reason": "organization"}})
}

// proceedOrg runs in proceed: it settles the organization of the sign-in and checks that
// the user signed in the way the organization requires. It returns false when it has
// answered the request (an error, the organization picker, or a sign-in at the
// organization's provider).
func (s *Server) proceedOrg(w http.ResponseWriter, r *http.Request, interactionID string, ix *store.Interaction, cl *client, u *store.User, sess *store.Session) bool {
	p := &ix.Params
	ctx := r.Context()
	d := s.decideOrg(ctx, cl, p, u, sess.Upstream)
	switch {
	case d.failed:
		s.authError(w, r, p, "server_error", "")
		return false
	case d.denied != "":
		s.store.CompleteInteraction(ctx, ix.IDHash)
		s.orgDenied(r, cl, u)
		s.authError(w, r, p, "access_denied", d.denied)
		return false
	case d.pick:
		if hasPrompt(p, "none") {
			s.store.CompleteInteraction(ctx, ix.IDHash)
			s.authError(w, r, p, "account_selection_required", "choose an organization")
			return false
		}
		p.PickOrg = true
		if err := s.store.SetInteractionParams(ctx, ix.IDHash, *p); err != nil {
			s.authError(w, r, p, "server_error", "")
			return false
		}
		http.Redirect(w, r, s.uiURL("organization", url.Values{"i": {interactionID}}), http.StatusSeeOther)
		return false
	case d.provider != "":
		if hasPrompt(p, "none") {
			s.store.CompleteInteraction(ctx, ix.IDHash)
			s.authError(w, r, p, "login_required", "")
			return false
		}
		np := *p
		np.OrgID, np.PickOrg = "", false
		nid, _, err := s.store.CreateInteraction(ctx, ix.Kind, np, ix.BrowserHash, s.cfg().Tokens.InteractionTTL.D())
		if err != nil {
			s.authError(w, r, p, "server_error", "")
			return false
		}
		s.store.CompleteInteraction(ctx, ix.IDHash)
		http.Redirect(w, r, s.providerURL(d.provider, nid), http.StatusSeeOther)
		return false
	}
	if p.OrgID != d.orgID {
		p.OrgID = d.orgID
		if err := s.store.SetInteractionParams(ctx, ix.IDHash, *p); err != nil {
			s.authError(w, r, p, "server_error", "")
			return false
		}
	}
	return true
}

// orgStage is the organization picker's part of an interaction (the user is in the
// approval stage's part).
type orgStage struct {
	Organizations []apiOrg `json:"organizations"`
}

// apiChooseOrg records the organization the user chose and continues the sign-in.
func (s *Server) apiChooseOrg(w http.ResponseWriter, r *http.Request) {
	ix, ok := s.interaction(w, r)
	if !ok {
		return
	}
	if !s.checkCSRF(r, ix.CSRF) {
		writeJSON(w, http.StatusForbidden, apiError{Error: "csrf"})
		return
	}
	var body struct {
		OrgID string `json:"organization"`
	}
	if !decodeBody(w, r, &body) {
		return
	}
	if ix.Kind != "authorize" || ix.UserID == "" || !ix.Params.PickOrg {
		writeJSON(w, http.StatusConflict, apiError{Error: "expired"})
		return
	}
	if _, err := s.store.OrgMembership(r.Context(), body.OrgID, ix.UserID); err != nil {
		writeJSON(w, http.StatusForbidden, apiError{Error: "access_denied"})
		return
	}
	p := ix.Params
	p.OrgID, p.PickOrg = body.OrgID, false
	if err := s.store.SetInteractionParams(r.Context(), ix.IDHash, p); err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	writeJSON(w, http.StatusOK, apiRedirect{Redirect: s.cfg().URL("/resume?" + url.Values{"interaction": {r.PathValue("id")}}.Encode())})
}

// homeRealm is the provider a sign-in with this email address uses instead of a password:
// that of the organization its domain belongs to, if that organization has one.
func (s *Server) homeRealm(ctx context.Context, email string) string {
	if !s.cfg().Organizations.Enabled {
		return ""
	}
	email = strings.ToLower(strings.TrimSpace(email))
	at := strings.LastIndexByte(email, '@')
	if at < 0 {
		return ""
	}
	o, err := s.store.OrgByDomain(ctx, email[at+1:])
	if err != nil || o.Upstream == "" || s.cfg().Upstream(o.Upstream) == nil {
		return ""
	}
	return o.Upstream
}

// ---- the account page --------------------------------------------------------------------

// apiAccountOrgs is the account page's organization panel: the user's memberships and the
// invitations to their verified address.
type apiAccountOrgs struct {
	Memberships []OrgMembershipView `json:"memberships"`
	Invitations []apiOrgInvite      `json:"invitations"`
	CustomRoles []string            `json:"custom_roles"`
}

// apiOrgInvite is an invitation as the account page shows it.
type apiOrgInvite struct {
	ID        string   `json:"id"`
	Org       apiOrg   `json:"organization"`
	Email     string   `json:"email"`
	Role      string   `json:"role"`
	Roles     []string `json:"roles"`
	ExpiresAt int64    `json:"expires_at"`
}

func (s *Server) toAPIInvite(ctx context.Context, inv *store.OrgInvite) (apiOrgInvite, bool) {
	o, err := s.store.Org(ctx, inv.OrgID)
	if err != nil {
		return apiOrgInvite{}, false
	}
	return apiOrgInvite{ID: inv.ID, Org: toAPIOrg(o), Email: inv.Email, Role: inv.Role, Roles: nonNil(inv.Roles), ExpiresAt: inv.ExpiresAt}, true
}

func (s *Server) apiAccountOrgs(w http.ResponseWriter, r *http.Request) {
	_, user, ok := s.accountSession(w, r)
	if !ok {
		return
	}
	if !s.cfg().Organizations.Enabled {
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
		return
	}
	ctx := r.Context()
	orgs, err := s.store.UserOrgs(ctx, user.ID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	out := apiAccountOrgs{Memberships: []OrgMembershipView{}, Invitations: []apiOrgInvite{}, CustomRoles: nonNil(s.cfg().Organizations.Roles)}
	for _, o := range orgs {
		out.Memberships = append(out.Memberships, orgMembershipView(o))
	}
	// Only a verified address proves the invitation is the user's.
	if user.EmailVerified {
		invs, err := s.store.InvitesFor(ctx, user.Email)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
			return
		}
		for _, inv := range invs {
			if v, ok := s.toAPIInvite(ctx, inv); ok {
				out.Invitations = append(out.Invitations, v)
			}
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// apiAcceptInvite accepts an invitation to the user's verified address.
func (s *Server) apiAcceptInvite(w http.ResponseWriter, r *http.Request) {
	_, user, ok := s.accountChange(w, r, false)
	if !ok {
		return
	}
	if !s.cfg().Organizations.Enabled || !user.EmailVerified {
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
		return
	}
	inv, err := s.store.AcceptOrgInvite(r.Context(), r.PathValue("id"), user.ID, user.Email)
	if err != nil {
		writeDirectoryError(w, err)
		return
	}
	s.audit(r, store.AuditEvent{Event: "org_invitation_accepted", UserID: user.ID, Detail: map[string]any{"org": inv.OrgID, "invitation": inv.ID, "role": inv.Role}})
	w.WriteHeader(http.StatusNoContent)
}

// apiDeclineInvite declines an invitation to the user's verified address.
func (s *Server) apiDeclineInvite(w http.ResponseWriter, r *http.Request) {
	_, user, ok := s.accountChange(w, r, false)
	if !ok {
		return
	}
	if !s.cfg().Organizations.Enabled || !user.EmailVerified {
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
		return
	}
	invs, err := s.store.InvitesFor(r.Context(), user.Email)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	id := r.PathValue("id")
	i := slices.IndexFunc(invs, func(x *store.OrgInvite) bool { return x.ID == id })
	if i < 0 {
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
		return
	}
	if _, err := s.store.DeleteOrgInvite(r.Context(), "", id); err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	s.audit(r, store.AuditEvent{Event: "org_invitation_declined", UserID: user.ID, Detail: map[string]any{"org": invs[i].OrgID, "invitation": id}})
	w.WriteHeader(http.StatusNoContent)
}

// orgActor loads the signed-in user's membership of the organization in the path, for a
// call that manages it: only its owners and admins may. read is a call that changes
// nothing (no CSRF token needed).
func (s *Server) orgActor(w http.ResponseWriter, r *http.Request, read bool) (*store.User, *store.Organization, *store.OrgMember, bool) {
	var user *store.User
	var ok bool
	if read {
		_, user, ok = s.accountSession(w, r)
	} else {
		_, user, ok = s.accountChange(w, r, false)
	}
	if !ok {
		return nil, nil, nil, false
	}
	if !s.cfg().Organizations.Enabled {
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
		return nil, nil, nil, false
	}
	o, err := s.store.Org(r.Context(), r.PathValue("org"))
	if err != nil || o.ID != r.PathValue("org") {
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
		return nil, nil, nil, false
	}
	m, err := s.store.OrgMembership(r.Context(), o.ID, user.ID)
	if err != nil {
		// Not a member: the organization isn't theirs to see.
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
		return nil, nil, nil, false
	}
	return user, o, m, true
}

func manages(m *store.OrgMember) bool { return m.Role == config.OrgOwner || m.Role == config.OrgAdmin }

// apiOrgPanel is what an organization's owners and admins see of it.
type apiOrgPanel struct {
	Org         apiOrg          `json:"organization"`
	Members     []OrgMemberView `json:"members"`
	Invitations []apiOrgInvite  `json:"invitations"`
}

func (s *Server) apiOrgMembers(w http.ResponseWriter, r *http.Request) {
	_, o, m, ok := s.orgActor(w, r, true)
	if !ok {
		return
	}
	if !manages(m) {
		writeJSON(w, http.StatusForbidden, apiError{Error: "forbidden"})
		return
	}
	ctx := r.Context()
	members, err := s.OrgMembers(ctx, o.ID)
	if err != nil {
		writeDirectoryError(w, err)
		return
	}
	invs, err := s.store.OrgInvites(ctx, o.ID)
	if err != nil {
		writeDirectoryError(w, err)
		return
	}
	out := apiOrgPanel{Org: toAPIOrg(o), Members: members, Invitations: []apiOrgInvite{}}
	for _, inv := range invs {
		if v, ok := s.toAPIInvite(ctx, inv); ok {
			out.Invitations = append(out.Invitations, v)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// apiOrgRoleBody is a membership's roles, or an invitation's.
type apiOrgRoleBody struct {
	Email string   `json:"email"`
	Role  string   `json:"role"`
	Roles []string `json:"roles"`
}

func (s *Server) apiOrgInvite(w http.ResponseWriter, r *http.Request) {
	user, o, m, ok := s.orgActor(w, r, false)
	if !ok {
		return
	}
	var body apiOrgRoleBody
	if !decodeBody(w, r, &body) {
		return
	}
	// Owners make owners; admins invite admins and members.
	if !manages(m) || (body.Role == config.OrgOwner && m.Role != config.OrgOwner) {
		writeJSON(w, http.StatusForbidden, apiError{Error: "forbidden"})
		return
	}
	inv, err := s.InviteToOrg(r.Context(), r, o.ID, body.Email, body.Role, body.Roles, user.ID, "org_admin")
	if err != nil {
		writeDirectoryError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, inv)
}

func (s *Server) apiOrgRevokeInvite(w http.ResponseWriter, r *http.Request) {
	user, o, m, ok := s.orgActor(w, r, false)
	if !ok {
		return
	}
	if !manages(m) {
		writeJSON(w, http.StatusForbidden, apiError{Error: "forbidden"})
		return
	}
	id := r.PathValue("id")
	removed, err := s.store.DeleteOrgInvite(r.Context(), o.ID, id)
	if err != nil {
		writeDirectoryError(w, err)
		return
	}
	if !removed {
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
		return
	}
	s.audit(r, store.AuditEvent{Event: "org_invitation_revoked", UserID: user.ID, Detail: map[string]any{"by": "org_admin", "org": o.ID, "invitation": id}})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) apiOrgSetMember(w http.ResponseWriter, r *http.Request) {
	user, o, m, ok := s.orgActor(w, r, false)
	if !ok {
		return
	}
	var body apiOrgRoleBody
	if !decodeBody(w, r, &body) {
		return
	}
	targetID := r.PathValue("user")
	target, err := s.store.OrgMembership(r.Context(), o.ID, targetID)
	if err != nil {
		// Members are added by invitation only.
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
		return
	}
	// Only owners make an owner, or change one.
	if !manages(m) || ((body.Role == config.OrgOwner || target.Role == config.OrgOwner) && m.Role != config.OrgOwner) {
		writeJSON(w, http.StatusForbidden, apiError{Error: "forbidden"})
		return
	}
	roles, err := s.checkOrgRoles(body.Role, body.Roles)
	if err != nil {
		writeDirectoryError(w, err)
		return
	}
	if err := s.store.SetOrgMember(r.Context(), o.ID, targetID, body.Role, roles); err != nil {
		writeDirectoryError(w, err)
		return
	}
	s.audit(r, store.AuditEvent{Event: "org_member_set", UserID: targetID, Detail: map[string]any{"by": "org_admin", "actor": user.ID, "org": o.ID, "role": body.Role, "roles": roles}})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) apiOrgRemoveMember(w http.ResponseWriter, r *http.Request) {
	user, o, m, ok := s.orgActor(w, r, false)
	if !ok {
		return
	}
	targetID := r.PathValue("user")
	target, err := s.store.OrgMembership(r.Context(), o.ID, targetID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
		return
	}
	// Anyone may leave; owners and admins remove others, and only owners remove an owner.
	self := targetID == user.ID
	if !self && (!manages(m) || (target.Role == config.OrgOwner && m.Role != config.OrgOwner)) {
		writeJSON(w, http.StatusForbidden, apiError{Error: "forbidden"})
		return
	}
	removed, err := s.store.RemoveOrgMember(r.Context(), o.ID, targetID)
	if err != nil {
		writeDirectoryError(w, err)
		return
	}
	if !removed {
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
		return
	}
	by := "org_admin"
	if self {
		by = "user"
	}
	s.audit(r, store.AuditEvent{Event: "org_member_removed", UserID: targetID, Detail: map[string]any{"by": by, "actor": user.ID, "org": o.ID}})
	w.WriteHeader(http.StatusNoContent)
}

// ---- the admin API -----------------------------------------------------------------------

// adminOrg is an organization with its members and invitations.
type adminOrg struct {
	*store.Organization
	Members     []OrgMemberView    `json:"members"`
	Invitations []*store.OrgInvite `json:"invitations"`
	// CustomRoles are the realm's custom organization roles (organizations.roles).
	CustomRoles []string `json:"custom_roles"`
}

func (s *Server) adminOrgs(w http.ResponseWriter, r *http.Request) {
	list, err := s.Orgs(r.Context())
	if err != nil {
		writeDirectoryError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Organizations []*store.Organization `json:"organizations"`
	}{list})
}

func (s *Server) adminCreateOrg(w http.ResponseWriter, r *http.Request) {
	var body OrgSpec
	if !decodeBody(w, r, &body) {
		return
	}
	o, err := s.CreateOrg(r.Context(), body, adminBy(r))
	if err != nil {
		writeDirectoryError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, o)
}

func (s *Server) adminGetOrg(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	o, err := s.org(ctx, r.PathValue("org"))
	if err != nil {
		writeDirectoryError(w, err)
		return
	}
	members, err := s.OrgMembers(ctx, o.ID)
	if err != nil {
		writeDirectoryError(w, err)
		return
	}
	invs, err := s.store.OrgInvites(ctx, o.ID)
	if err != nil {
		writeDirectoryError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, adminOrg{Organization: o, Members: members, Invitations: invs, CustomRoles: nonNil(s.cfg().Organizations.Roles)})
}

func (s *Server) adminUpdateOrg(w http.ResponseWriter, r *http.Request) {
	var body OrgUpdate
	if !decodeBody(w, r, &body) {
		return
	}
	o, err := s.UpdateOrg(r.Context(), r.PathValue("org"), body, adminBy(r))
	if err != nil {
		writeDirectoryError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, o)
}

func (s *Server) adminDeleteOrg(w http.ResponseWriter, r *http.Request) {
	if err := s.DeleteOrg(r.Context(), r.PathValue("org"), adminBy(r)); err != nil {
		writeDirectoryError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) adminSetOrgMember(w http.ResponseWriter, r *http.Request) {
	var body apiOrgRoleBody
	if !decodeBody(w, r, &body) {
		return
	}
	if body.Role == "" {
		body.Role = config.OrgMember
	}
	if err := s.SetOrgMember(r.Context(), r.PathValue("org"), r.PathValue("user"), body.Role, body.Roles, adminBy(r)); err != nil {
		writeDirectoryError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) adminRemoveOrgMember(w http.ResponseWriter, r *http.Request) {
	if err := s.RemoveOrgMember(r.Context(), r.PathValue("org"), r.PathValue("user"), adminBy(r)); err != nil {
		writeDirectoryError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) adminInviteToOrg(w http.ResponseWriter, r *http.Request) {
	var body apiOrgRoleBody
	if !decodeBody(w, r, &body) {
		return
	}
	if body.Role == "" {
		body.Role = config.OrgMember
	}
	inv, err := s.InviteToOrg(r.Context(), nil, r.PathValue("org"), body.Email, body.Role, body.Roles, "", adminBy(r))
	if err != nil {
		writeDirectoryError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, inv)
}

func (s *Server) adminRevokeOrgInvite(w http.ResponseWriter, r *http.Request) {
	if err := s.RevokeOrgInvite(r.Context(), r.PathValue("org"), r.PathValue("id"), adminBy(r)); err != nil {
		writeDirectoryError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
