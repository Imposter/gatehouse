package config

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	ldap "github.com/go-ldap/ldap/v3"
)

// ---- LDAP / Active Directory ------------------------------------------------------------

// LDAP is a directory people sign in to with the password form: Gatehouse finds their entry
// (as the service account, or anonymously), binds as it with the password they typed, and
// signs them in to the Gatehouse user linked to the entry's stable ID, created at the first
// sign-in. The directory owns the password: Gatehouse never stores, checks the strength of,
// resets or changes it.
type LDAP struct {
	// Directory ID: Names the directory in metrics, sessions and linked identities:
	// lowercase letters, digits, - and _. Unique among directories and upstreams; local,
	// passkey, email and scim are reserved.
	ID string `yaml:"id" example:"corp" docs:"directory.md#ldap-and-active-directory"`
	// Name: The directory's name as people see it, such as on the account page. Empty means
	// the ID.
	Name string `yaml:"name" example:"Corp directory"`
	// Preset: Fills in the user filter, username attributes, ID, email, name and group
	// attributes of a kind of directory: active_directory, openldap or freeipa (389 Directory
	// Server). Anything set alongside wins.
	Preset string `yaml:"preset" example:"active_directory" docs:"directory.md#ldap-and-active-directory"`
	// Server URL: The directory server: ldaps://host[:port] (TLS from the start, port 636)
	// or ldap://host[:port] (port 389, upgraded with StartTLS).
	URL string `yaml:"url" example:"ldaps://dc1.corp.example.com"`
	// Insecure connection: Allows plain ldap:// without StartTLS, only to a loopback address
	// (a directory on the same host, or tests).
	Insecure bool `yaml:"insecure" advanced:"true"`
	// CA file: The certificate authorities (PEM) that verify the server's certificate.
	// Empty means the system's roots.
	CAFile string `yaml:"ca_file" example:"/etc/gatehouse/corp-ca.pem"`
	// TLS server name: The name the server's certificate must have, when the URL's host is
	// an address or another name. Empty means the URL's host.
	ServerName string `yaml:"server_name" example:"dc1.corp.example.com" advanced:"true"`
	// Bind DN: The DN of the service account users are looked up with, which needs to read
	// user and group entries. Empty means an anonymous search.
	BindDN string `yaml:"bind_dn" example:"CN=gatehouse,OU=Service Accounts,DC=corp,DC=example,DC=com"`
	// Bind password: The service account's password. Set it or a bind password file, not
	// both; needs the bind DN.
	BindPassword string `yaml:"bind_password" file:"bind_password_file"`
	// Bind password file: A file holding the service account's password. Set it or the bind
	// password, not both.
	BindPasswordFile string `yaml:"bind_password_file" example:"/etc/gatehouse/secrets/ldap-bind"`
	// User search: Where user entries are and how a typed username finds one.
	Users LDAPUserSearch `yaml:"users" docs:"directory.md#signing-in"`
	// Attributes: Which entry attributes give the user's stable ID, email, name and custom
	// attributes.
	Attributes LDAPAttributes `yaml:"attributes"`
	// Groups: How a user's directory groups are found and which Gatehouse groups they map
	// to.
	Groups LDAPGroups `yaml:"groups"`
	// Trust emails: Counts the mail attribute as a verified address. Only for a directory
	// whose addresses its administrators set: users who can write their own mail attribute
	// could claim any address.
	TrustEmail bool `yaml:"trust_email"`
	// Connection pool size: How many service-account connections are kept open for
	// searches.
	PoolSize int `yaml:"pool_size" default:"4" min:"1" max:"64" unit:"connections" advanced:"true"`
	// Timeout: How long connecting, and each operation on the directory, may take.
	Timeout Duration `yaml:"timeout" default:"5s" min:"1s" max:"1m" advanced:"true"`
	// Sync: The periodic sync that updates and disables accounts from the directory.
	Sync LDAPSync `yaml:"sync" docs:"directory.md#sync"`

	tls *tls.Config
}

// LDAPUserSearch says where the entries are and how a typed username finds one.
type LDAPUserSearch struct {
	// Base DN: The DN under which user entries are searched. Required.
	BaseDN string `yaml:"base_dn" example:"OU=People,DC=corp,DC=example,DC=com"`
	// Search scope: How deep the search goes: sub (the base DN and everything under it) or
	// one (only its direct children).
	Scope string `yaml:"scope" default:"sub" advanced:"true"`
	// User filter: An LDAP filter selecting the entries that are users, ANDed with the typed
	// username's match. Empty means the preset's, or else (objectClass=person).
	Filter string `yaml:"filter" example:"(objectClass=inetOrgPerson)"`
	// Username attributes: The attributes a typed username is matched against (any of them
	// may match), such as uid, sAMAccountName or userPrincipalName. Empty means the preset's,
	// or else uid.
	UsernameAttributes []string `yaml:"username_attributes"`
}

// LDAPAttributes maps entry attributes to the Gatehouse profile.
type LDAPAttributes struct {
	// ID attribute: The entry's stable, never reassigned identifier, which links it to the
	// Gatehouse account: entryUUID, objectGUID, ipaUniqueID or nsUniqueId. Required unless a
	// preset sets it; never the DN or the email.
	//
	// DNs, emails and usernames change and can be reused for someone else, so they are
	// refused.
	ID string `yaml:"id" example:"entryUUID"`
	// Email attribute: The attribute holding the user's email address.
	Email string `yaml:"email" default:"mail"`
	// Name attribute: The attribute holding the user's display name. Empty means the
	// preset's, or else cn.
	Name string `yaml:"name" example:"displayName"`
	// Custom attributes: Sets Gatehouse custom attributes (attributes:) from entry
	// attributes, as Gatehouse attribute name to LDAP attribute. A string_list gets every
	// value, other types the first.
	Custom map[string]string `yaml:"custom" needs:"attributes" docs:"configuration.md#custom-user-attributes"`
}

// LDAPGroups maps directory groups to Gatehouse groups (database groups, created when
// missing). Membership of a mapped group follows the directory at every sign-in and sync;
// the groups that aren't mapped are left alone.
type LDAPGroups struct {
	// Member-of attribute: The user attribute that lists the DNs of their groups (memberOf on
	// Active Directory, FreeIPA and OpenLDAP with the memberof overlay). Set this or a group
	// search base DN, not both.
	MemberOf string `yaml:"member_of" example:"memberOf"`
	// Group search base DN: Finds groups with a search under this DN instead of a member-of
	// attribute. Empty means no group search.
	BaseDN string `yaml:"base_dn" example:"OU=Groups,DC=corp,DC=example,DC=com"`
	// Group filter: An LDAP filter selecting the entries that are groups in the group
	// search. Only with a group search base DN.
	Filter string `yaml:"filter" default:"(|(objectClass=groupOfNames)(objectClass=groupOfUniqueNames)(objectClass=posixGroup)(objectClass=group))" advanced:"true"`
	// Member attribute: The group attribute that lists its members, such as member or
	// uniqueMember. Only with a group search base DN.
	MemberAttribute string `yaml:"member_attribute" default:"member" advanced:"true"`
	// Member UID attribute: A user attribute whose value the member attribute holds instead
	// of the user's DN (uid, for memberUid groups). Only with a group search; empty means
	// the DN.
	MemberUID string `yaml:"member_uid" example:"uid" advanced:"true"`
	// Group map: Directory group DN to Gatehouse group name. DNs are compared
	// case-insensitively; the groups are database groups, created when missing, never
	// configured groups.
	Map map[string]string `yaml:"map" docs:"configuration.md#groups"`

	mapped map[string]string // normalized DN -> group
}

// LDAPSync is the periodic sync. Off unless Interval is set.
type LDAPSync struct {
	// Sync interval: How often the whole directory is searched to update and disable
	// accounts; one instance runs each sync. Empty or 0 turns the sync off.
	Interval Duration `yaml:"interval" min:"5m" docs:"directory.md#sync"`
	// Disable missing users: Disables Gatehouse accounts whose entry is gone or no longer
	// matches the user filter. Accounts disabled in the directory are always disabled.
	DisableMissing *bool `yaml:"disable_missing" default:"true"`
	// Sync page size: How many entries each page of the sync's search returns.
	PageSize int `yaml:"page_size" default:"500" min:"1" max:"5000" unit:"entries" advanced:"true"`
}

// Presets of the directories most deployments have.
var ldapPresets = map[string]LDAP{
	"active_directory": {
		Users:      LDAPUserSearch{Filter: "(&(objectCategory=person)(objectClass=user))", UsernameAttributes: []string{"sAMAccountName", "userPrincipalName"}},
		Attributes: LDAPAttributes{ID: "objectGUID", Email: "mail", Name: "displayName"},
		Groups:     LDAPGroups{MemberOf: "memberOf"},
	},
	"openldap": {
		Users:      LDAPUserSearch{Filter: "(objectClass=inetOrgPerson)", UsernameAttributes: []string{"uid"}},
		Attributes: LDAPAttributes{ID: "entryUUID", Email: "mail", Name: "cn"},
	},
	"freeipa": {
		Users:      LDAPUserSearch{Filter: "(objectClass=person)", UsernameAttributes: []string{"uid"}},
		Attributes: LDAPAttributes{ID: "ipaUniqueID", Email: "mail", Name: "displayName"},
		Groups:     LDAPGroups{MemberOf: "memberOf"},
	},
}

// IsActiveDirectory reports whether the stable ID is AD's objectGUID (binary, written as a
// GUID).
func (l *LDAP) IsActiveDirectory() bool { return strings.EqualFold(l.Attributes.ID, "objectGUID") }

// TLSConfig is the TLS configuration for ldaps:// and StartTLS.
func (l *LDAP) TLSConfig() *tls.Config { return l.tls.Clone() }

// StartTLS reports whether a ldap:// connection is upgraded with StartTLS.
func (l *LDAP) StartTLS() bool { return strings.HasPrefix(l.URL, "ldap://") && !l.Insecure }

// GroupFor is the Gatehouse group a directory group DN maps to, or "".
func (l *LDAP) GroupFor(dn string) string { return l.Groups.mapped[NormalizeDN(dn)] }

// MappedGroups lists the Gatehouse groups the directory manages the membership of.
func (l *LDAP) MappedGroups() []string {
	var out []string
	for _, g := range l.Groups.mapped {
		if !slices.Contains(out, g) {
			out = append(out, g)
		}
	}
	slices.Sort(out)
	return out
}

// SearchesGroups reports whether groups are found with a group search (not memberOf).
func (l *LDAP) SearchesGroups() bool { return l.Groups.BaseDN != "" }

// Disables reports whether the sync disables users whose entry is gone.
func (s *LDAPSync) Disables() bool { return s.DisableMissing == nil || *s.DisableMissing }

// Addr is the scheme and host:port of the URL, with the scheme's default port.
func (l *LDAP) Addr() (scheme, addr string) {
	u, _ := url.Parse(l.URL)
	port := u.Port()
	if port == "" {
		port = "389"
		if u.Scheme == "ldaps" {
			port = "636"
		}
	}
	return u.Scheme, net.JoinHostPort(u.Hostname(), port)
}

// NormalizeDN is a DN in a form two spellings of it share (case, spacing), or the
// lowercased string when it doesn't parse.
func NormalizeDN(dn string) string {
	p, err := ldap.ParseDN(dn)
	if err != nil {
		return strings.ToLower(strings.TrimSpace(dn))
	}
	parts := make([]string, 0, len(p.RDNs))
	for _, rdn := range p.RDNs {
		avs := make([]string, 0, len(rdn.Attributes))
		for _, a := range rdn.Attributes {
			avs = append(avs, strings.ToLower(a.Type)+"="+strings.ToLower(a.Value))
		}
		slices.Sort(avs)
		parts = append(parts, strings.Join(avs, "+"))
	}
	return strings.Join(parts, ",")
}

// LDAPProvider returns the directory with this ID, or nil.
func (c *Config) LDAPProvider(id string) *LDAP {
	for _, l := range c.LDAP {
		if l.ID == id {
			return l
		}
	}
	return nil
}

// DirectoryPasswords reports whether the password form signs in to a directory.
func (c *Config) DirectoryPasswords() bool { return len(c.LDAP) > 0 }

func (c *Config) finishLDAP(baseDir string) error {
	seen := map[string]bool{}
	for _, l := range c.LDAP {
		if l == nil {
			return errors.New("ldap: empty entry")
		}
		if err := l.finish(c, baseDir); err != nil {
			return fmt.Errorf("ldap %s: %w", l.ID, err)
		}
		if seen[l.ID] {
			return fmt.Errorf("ldap: duplicate id %q", l.ID)
		}
		seen[l.ID] = true
	}
	return nil
}

func (l *LDAP) finish(c *Config, baseDir string) error {
	if !upstreamIDRe.MatchString(l.ID) {
		return errors.New("id: use lowercase letters, digits, - and _")
	}
	switch l.ID {
	case "local", "passkey", "email", "scim":
		return errors.New("id: the name of a built-in sign-in method")
	}
	if c.upstreams[l.ID] != nil {
		return errors.New("id: already an upstream's")
	}
	if l.Preset != "" {
		p, ok := ldapPresets[l.Preset]
		if !ok {
			return fmt.Errorf("unknown preset %q (active_directory, openldap, freeipa)", l.Preset)
		}
		def(&l.Users.Filter, p.Users.Filter)
		if len(l.Users.UsernameAttributes) == 0 {
			l.Users.UsernameAttributes = p.Users.UsernameAttributes
		}
		def(&l.Attributes.ID, p.Attributes.ID)
		def(&l.Attributes.Email, p.Attributes.Email)
		def(&l.Attributes.Name, p.Attributes.Name)
		if l.Groups.BaseDN == "" {
			def(&l.Groups.MemberOf, p.Groups.MemberOf)
		}
	}
	def(&l.Name, l.ID)
	def(&l.Users.Filter, "(objectClass=person)")
	def(&l.Users.Scope, "sub")
	def(&l.Attributes.Email, "mail")
	def(&l.Attributes.Name, "cn")
	def(&l.PoolSize, 4)
	def(&l.Timeout, Duration(5*time.Second))
	def(&l.Sync.PageSize, 500)
	if len(l.Users.UsernameAttributes) == 0 {
		l.Users.UsernameAttributes = []string{"uid"}
	}

	u, err := url.Parse(l.URL)
	if err != nil || (u.Scheme != "ldaps" && u.Scheme != "ldap") || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
		return errors.New("url: use ldaps://host[:port] or ldap://host[:port]")
	}
	host := u.Hostname()
	if l.Insecure && (u.Scheme != "ldap" || !IsLoopbackHost(host)) {
		return errors.New("insecure (no TLS) is only for ldap:// on the loopback interface")
	}
	l.tls = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}
	if l.ServerName != "" {
		l.tls.ServerName = l.ServerName
	}
	if l.CAFile != "" {
		path := l.CAFile
		if !filepath.IsAbs(path) {
			path = filepath.Join(baseDir, path)
		}
		pem, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("ca_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return errors.New("ca_file: no PEM certificates in it")
		}
		l.tls.RootCAs = pool
	}

	if l.BindPasswordFile != "" {
		if l.BindPassword != "" {
			return errors.New("set bind_password or bind_password_file, not both")
		}
		s, err := readSecretFile(baseDir, l.BindPasswordFile)
		if err != nil {
			return fmt.Errorf("bind_password_file: %w", err)
		}
		l.BindPassword = s
	}
	switch {
	case l.BindDN == "" && l.BindPassword != "":
		return errors.New("bind_password without bind_dn")
	case l.BindDN != "" && l.BindPassword == "":
		return errors.New("bind_dn needs bind_password or bind_password_file (an unauthenticated bind is refused)")
	}
	for name, dn := range map[string]string{"bind_dn": l.BindDN, "users.base_dn": l.Users.BaseDN, "groups.base_dn": l.Groups.BaseDN} {
		if dn == "" {
			continue
		}
		if _, err := ldap.ParseDN(dn); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	if l.Users.BaseDN == "" {
		return errors.New("users.base_dn is required")
	}
	if l.Users.Scope != "sub" && l.Users.Scope != "one" {
		return errors.New("users.scope: sub or one")
	}
	if _, err := ldap.CompileFilter(l.Users.Filter); err != nil {
		return fmt.Errorf("users.filter: %w", err)
	}
	if l.Attributes.ID == "" {
		return errors.New("attributes.id is required: the entry's stable identifier (entryUUID, objectGUID, ipaUniqueID or nsUniqueId)")
	}
	switch strings.ToLower(l.Attributes.ID) {
	case "dn", "distinguishedname", "mail", "email", "uid", "cn", "samaccountname", "userprincipalname":
		return fmt.Errorf("attributes.id: %s can change or be given to someone else; use entryUUID, objectGUID, ipaUniqueID or nsUniqueId", l.Attributes.ID)
	}
	names := append([]string{l.Attributes.ID, l.Attributes.Email, l.Attributes.Name, l.Groups.MemberOf, l.Groups.MemberAttribute, l.Groups.MemberUID}, l.Users.UsernameAttributes...)
	for _, a := range names {
		if a != "" && !IsLDAPAttribute(a) {
			return fmt.Errorf("%q is not an LDAP attribute name", a)
		}
	}
	for name, attr := range l.Attributes.Custom {
		if c.Attribute(name) == nil {
			return fmt.Errorf("attributes.custom: no attribute %q is configured (attributes:)", name)
		}
		if !IsLDAPAttribute(attr) {
			return fmt.Errorf("attributes.custom.%s: %q is not an LDAP attribute name", name, attr)
		}
	}

	g := &l.Groups
	if g.MemberOf != "" && g.BaseDN != "" {
		return errors.New("groups: set member_of or a group search (base_dn), not both")
	}
	if g.BaseDN != "" {
		def(&g.Filter, "(|(objectClass=groupOfNames)(objectClass=groupOfUniqueNames)(objectClass=posixGroup)(objectClass=group))")
		if _, err := ldap.CompileFilter(g.Filter); err != nil {
			return fmt.Errorf("groups.filter: %w", err)
		}
		def(&g.MemberAttribute, "member")
	} else if g.Filter != "" || g.MemberAttribute != "" || g.MemberUID != "" {
		return errors.New("groups: filter, member_attribute and member_uid are for a group search (groups.base_dn)")
	}
	if len(g.Map) > 0 && g.MemberOf == "" && g.BaseDN == "" {
		return errors.New("groups.map needs groups.member_of or a group search (groups.base_dn)")
	}
	g.mapped = map[string]string{}
	for dn, name := range g.Map {
		if _, err := ldap.ParseDN(dn); err != nil || dn == "" {
			return fmt.Errorf("groups.map: %q is not a DN", dn)
		}
		if !GroupNameRe.MatchString(name) {
			return fmt.Errorf("groups.map: %q is not a group name", name)
		}
		if c.ConfigGroup(name) != nil {
			return fmt.Errorf("groups.map: %s is a configured group (its members are its rule's); map to a database group", name)
		}
		g.mapped[NormalizeDN(dn)] = name
	}
	switch {
	case l.Sync.Interval != 0 && l.Sync.Interval.D() < 5*time.Minute:
		return errors.New("sync.interval: at least 5m")
	case l.Sync.PageSize < 1 || l.Sync.PageSize > 5000:
		return errors.New("sync.page_size: 1 to 5000")
	case l.PoolSize < 1 || l.PoolSize > 64:
		return errors.New("pool_size: 1 to 64")
	case l.Timeout.D() < time.Second || l.Timeout.D() > time.Minute:
		return errors.New("timeout: 1s to 1m")
	}
	return nil
}

// IsLDAPAttribute reports whether s is an attribute name (RFC 4512 descr) or an OID.
func IsLDAPAttribute(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9', r == '-', r == '.':
			if i == 0 && r == '-' {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// ---- SCIM ----------------------------------------------------------------------------------

// SCIM is the SCIM 2.0 service (RFC 7643, 7644) at <issuer>/scim/v2, for an identity
// provider (Entra ID, Okta, ...) to create, update, disable and delete users and groups.
// Off unless a client is configured.
type SCIM struct {
	// Provisioning clients: Each identity provider that provisions users, with its bearer
	// token. Empty turns the SCIM service off.
	Clients []*SCIMClient `yaml:"clients" docs:"directory.md#scim-20-provisioning"`
	// On delete: What DELETE /Users/{id} does: disable (the account stays, disabled, and can
	// come back) or delete (the account is deleted).
	Delete string `yaml:"delete" default:"disable"`
	// Trust emails: Counts the email addresses the provider sends as verified. Only for a
	// provider that sends addresses it has checked.
	TrustEmail bool `yaml:"trust_email"`
	// Linked upstream: An upstream, by ID, whose sign-ins land on the provisioned accounts: a
	// user's externalId is their subject there. Empty means provisioned users sign in some
	// other way.
	LinkUpstream string `yaml:"link_upstream" example:"entra-oidc" needs:"upstreams" docs:"directory.md#how-provisioned-users-sign-in"`
	// Attribute map: Sets Gatehouse custom attributes from SCIM attributes, as Gatehouse
	// attribute name to SCIM attribute (title, or an enterprise extension attribute written
	// with its URN).
	Attributes map[string]string `yaml:"attributes" needs:"attributes" docs:"configuration.md#custom-user-attributes"`
	// Page size limit: The most resources one page of a SCIM list returns.
	MaxResults int `yaml:"max_results" default:"200" min:"1" max:"1000" unit:"resources" advanced:"true"`
	// Local passwords: Lets provisioned accounts have a Gatehouse password and sign in with
	// it. Off, the provider decides how they sign in, and a local password can't get around
	// its policy.
	LocalPasswords bool `yaml:"local_passwords" docs:"directory.md#how-provisioned-users-sign-in"`
}

// SCIMClient is a provisioning client: an identity provider with its bearer token.
type SCIMClient struct {
	// Client ID: Names the provisioning client in audit events and metrics: lowercase
	// letters, digits, - and _.
	ID string `yaml:"id" example:"entra"`
	// Token hash: The hash of the client's bearer token (sha256:<hex>, from `gatehouse
	// secret`). Set this or a token file, not both.
	TokenHash string `yaml:"token_hash" file:"token_file"`
	// Token file: A file holding the client's bearer token itself. Set this or a token hash,
	// not both.
	TokenFile string `yaml:"token_file" example:"/etc/gatehouse/secrets/scim-entra"`

	digest []byte
}

const (
	SCIMDeleteDisable = "disable"
	SCIMDeleteDelete  = "delete"
)

// SCIMEnabled reports whether the SCIM service is on.
func (c *Config) SCIMEnabled() bool { return len(c.SCIM.Clients) > 0 }

// SCIMClientFor returns the SCIM client a bearer token belongs to, or nil. Every client's
// digest is compared (in constant time), so the time taken doesn't say which matched.
func (c *Config) SCIMClientFor(token string) *SCIMClient {
	var found *SCIMClient
	for _, cl := range c.SCIM.Clients {
		if checkDigest(cl.digest, token) && found == nil {
			found = cl
		}
	}
	return found
}

func (c *Config) finishSCIM(baseDir string) error {
	s := &c.SCIM
	def(&s.Delete, SCIMDeleteDisable)
	def(&s.MaxResults, 200)
	if s.Delete != SCIMDeleteDisable && s.Delete != SCIMDeleteDelete {
		return errors.New("scim.delete: disable or delete")
	}
	if s.MaxResults < 1 || s.MaxResults > 1000 {
		return errors.New("scim.max_results: 1 to 1000")
	}
	seen := map[string]bool{}
	for _, cl := range s.Clients {
		if cl == nil || !upstreamIDRe.MatchString(cl.ID) {
			return errors.New("scim.clients: each needs an id (lowercase letters, digits, - and _)")
		}
		if seen[cl.ID] {
			return fmt.Errorf("scim.clients: duplicate id %q", cl.ID)
		}
		seen[cl.ID] = true
		if cl.TokenHash != "" && cl.TokenFile != "" {
			return fmt.Errorf("scim client %s: set token_hash or token_file, not both", cl.ID)
		}
		d, err := readDigest(baseDir, cl.TokenHash, cl.TokenFile)
		if err != nil {
			return fmt.Errorf("scim client %s: %w", cl.ID, err)
		}
		if d == nil {
			return fmt.Errorf("scim client %s: set token_hash or token_file", cl.ID)
		}
		cl.digest = d
	}
	if s.LinkUpstream != "" && c.upstreams[s.LinkUpstream] == nil {
		return fmt.Errorf("scim.link_upstream: no upstream %q", s.LinkUpstream)
	}
	for name, path := range s.Attributes {
		if c.Attribute(name) == nil {
			return fmt.Errorf("scim.attributes: no attribute %q is configured (attributes:)", name)
		}
		canon := CanonicalSCIMAttribute(path)
		if canon == "" {
			return fmt.Errorf("scim.attributes.%s: %q is not one of %s", name, path, strings.Join(SCIMAttributes, ", "))
		}
		s.Attributes[name] = canon
	}
	return nil
}

// SCIMEnterprise is the enterprise User extension's schema (RFC 7643 §4.3).
const SCIMEnterprise = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"

// SCIMAttributes are the SCIM User attributes scim.attributes can map: single-valued
// strings of the core schema, and of the enterprise extension (written with its URN).
var SCIMAttributes = []string{"title", "userType", "preferredLanguage", "locale", "timezone", "nickName", "profileUrl",
	SCIMEnterprise + ":employeeNumber", SCIMEnterprise + ":costCenter", SCIMEnterprise + ":organization",
	SCIMEnterprise + ":division", SCIMEnterprise + ":department", SCIMEnterprise + ":manager"}

// CanonicalSCIMAttribute is a SCIMAttributes entry as written there (names compare
// case-insensitively), or "".
func CanonicalSCIMAttribute(path string) string {
	for _, a := range SCIMAttributes {
		if strings.EqualFold(a, path) {
			return a
		}
	}
	return ""
}
