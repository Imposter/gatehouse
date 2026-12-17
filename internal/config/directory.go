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
	ID   string `yaml:"id"`
	Name string `yaml:"name"`
	// Preset fills in the attributes and filters of a kind of directory: active_directory,
	// openldap or freeipa (389 Directory Server). Any of them can be overridden.
	Preset string `yaml:"preset"`
	// URL is ldaps://host[:port] (TLS from the start) or ldap://host[:port], which is
	// upgraded with StartTLS. Plain ldap:// without StartTLS is refused unless Insecure is
	// set and the host is the loopback interface.
	URL      string `yaml:"url"`
	Insecure bool   `yaml:"insecure"`
	// CAFile verifies the server's certificate (PEM) instead of the system roots.
	CAFile string `yaml:"ca_file"`
	// ServerName is the name the certificate must have. Default: the URL's host.
	ServerName string `yaml:"server_name"`
	// BindDN and BindPassword (or BindPasswordFile) are the service account the entries
	// are found with. Neither: an anonymous search.
	BindDN           string         `yaml:"bind_dn"`
	BindPassword     string         `yaml:"bind_password"`
	BindPasswordFile string         `yaml:"bind_password_file"`
	Users            LDAPUserSearch `yaml:"users"`
	Attributes       LDAPAttributes `yaml:"attributes"`
	Groups           LDAPGroups     `yaml:"groups"`
	// TrustEmail counts the mail attribute as a verified address. Only for a directory
	// whose addresses its administrators set: users who can write their own mail attribute
	// could claim any address here.
	TrustEmail bool `yaml:"trust_email"`
	// PoolSize is how many service-account connections are kept open. Default 4.
	PoolSize int `yaml:"pool_size"`
	// Timeout bounds connecting and each operation. Default 5s.
	Timeout Duration `yaml:"timeout"`
	Sync    LDAPSync `yaml:"sync"`

	tls *tls.Config
}

// LDAPUserSearch says where the entries are and how a typed username finds one.
type LDAPUserSearch struct {
	BaseDN string `yaml:"base_dn"`
	// Scope: sub (default: the base and everything under it) or one (its children).
	Scope string `yaml:"scope"`
	// Filter selects the entries that are users, e.g. (objectClass=person). The typed
	// username is matched against UsernameAttributes, escaped (RFC 4515), and ANDed with it.
	Filter string `yaml:"filter"`
	// UsernameAttributes are what a user may type: uid, sAMAccountName,
	// userPrincipalName, mail... Any of them may match.
	UsernameAttributes []string `yaml:"username_attributes"`
}

// LDAPAttributes maps entry attributes to the Gatehouse profile.
type LDAPAttributes struct {
	// ID is the entry's stable, never reassigned identifier: entryUUID, objectGUID,
	// ipaUniqueID or nsUniqueId. Never the DN or the email, which change (and can be
	// reused for someone else).
	ID    string `yaml:"id"`
	Email string `yaml:"email"`
	Name  string `yaml:"name"`
	// Custom sets Gatehouse attributes (attributes:) from entry attributes: Gatehouse
	// attribute name -> LDAP attribute (names are the operator's, so it is a map). A
	// string_list gets every value; the other types the first.
	Custom map[string]string `yaml:"custom"`
}

// LDAPGroups maps directory groups to Gatehouse groups (database groups, created when
// missing). Membership of a mapped group follows the directory at every sign-in and sync;
// the groups that aren't mapped are left alone.
type LDAPGroups struct {
	// MemberOf is the user attribute that lists the DNs of their groups (memberOf on
	// Active Directory, FreeIPA and OpenLDAP with the memberof overlay).
	MemberOf string `yaml:"member_of"`
	// Or a group search: groups under BaseDN matching Filter whose MemberAttribute holds
	// the user's DN (member, uniqueMember) or, with MemberUID, the value of that user
	// attribute (memberUid holding uid).
	BaseDN          string `yaml:"base_dn"`
	Filter          string `yaml:"filter"`
	MemberAttribute string `yaml:"member_attribute"`
	MemberUID       string `yaml:"member_uid"`
	// Map is directory group DN -> Gatehouse group name (DNs are the operator's, so it is
	// a map). DNs are compared case-insensitively.
	Map map[string]string `yaml:"map"`

	mapped map[string]string // normalized DN -> group
}

// LDAPSync is the periodic sync. Off unless Interval is set.
type LDAPSync struct {
	// Interval between syncs (at least 5m). One instance runs each sync.
	Interval Duration `yaml:"interval"`
	// DisableMissing disables Gatehouse users whose entry is gone (or no longer matches
	// the user filter). Default true. Users whose entry is disabled in the directory
	// (Active Directory's userAccountControl, nsAccountLock) are always disabled.
	DisableMissing *bool `yaml:"disable_missing"`
	// PageSize is the size of each page of the sync's search. Default 500.
	PageSize int `yaml:"page_size"`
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
	Clients []*SCIMClient `yaml:"clients"`
	// Delete is what DELETE /Users/{id} does: disable (the default: the account stays,
	// disabled, and can come back) or delete.
	Delete string `yaml:"delete"`
	// TrustEmail counts the addresses the provider sends as verified (the provider has
	// checked them).
	TrustEmail bool `yaml:"trust_email"`
	// LinkUpstream is an upstream (upstreams:) whose sign-ins land on the provisioned
	// accounts: a user's externalId is their subject (sub) at that upstream.
	LinkUpstream string `yaml:"link_upstream"`
	// Attributes sets Gatehouse attributes from SCIM attributes: Gatehouse attribute name ->
	// SCIM attribute ("title", or a schema URN and attribute: "urn:ietf:params:scim:schemas:
	// extension:enterprise:2.0:User:department"). Names are the operator's, so it is a map.
	Attributes map[string]string `yaml:"attributes"`
	// MaxResults is the most resources one page lists. Default 200.
	MaxResults int `yaml:"max_results"`
	// LocalPasswords lets provisioned accounts have a Gatehouse password (set through a
	// reset link or the account page) and sign in with it. Default false: the provider
	// decides how they sign in, and a local password would get around its policy.
	LocalPasswords bool `yaml:"local_passwords"`
}

// SCIMClient is a provisioning client: an identity provider with its bearer token.
type SCIMClient struct {
	ID string `yaml:"id"`
	// TokenHash ("sha256:<hex>", from `gatehouse secret`) or TokenFile (the token itself).
	TokenHash string `yaml:"token_hash"`
	TokenFile string `yaml:"token_file"`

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
