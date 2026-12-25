// Package ldapdir reads people from an LDAP or Active Directory server, and checks their
// passwords against it.
package ldapdir

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	ldap "github.com/go-ldap/ldap/v3"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/mail"
)

// Every filter Gatehouse builds escapes what a user typed (RFC 4515, ldap.EscapeFilter);
// the operator's own filters are ANDed around it. Referrals are never followed (go-ldap
// doesn't chase them; a referral answer is an error).

var (
	ErrNoEntry     = errors.New("no directory entry")
	ErrAmbiguous   = errors.New("several directory entries match")
	errBusy        = errors.New("directory connections busy")
	errBadUsername = errors.New("not a username")
)

// Entry is a user's entry, as Gatehouse uses it.
type Entry struct {
	DN       string
	ID       string // the stable ID, as text
	Email    string
	Name     string
	Disabled bool
	MemberOf []string
	raw      *ldap.Entry
}

// Directory is one LDAP provider's connections.
type Directory struct {
	Config *config.LDAP
	idle   chan *ldap.Conn // service-account connections, bound
	busy   chan struct{}   // at most pool_size operations at once
	dial   func() (*ldap.Conn, error)
}

// New is a directory's connections, none open yet.
func New(c *config.LDAP) *Directory {
	d := &Directory{Config: c, idle: make(chan *ldap.Conn, c.PoolSize), busy: make(chan struct{}, c.PoolSize)}
	d.dial = d.connect
	return d
}

// connect opens a connection: TLS from the start (ldaps), or upgraded with StartTLS. Only
// a loopback ldap:// with insecure: true stays in the clear (the config refuses others).
func (d *Directory) connect() (*ldap.Conn, error) {
	timeout := d.Config.Timeout.D()
	dialer := &net.Dialer{Timeout: timeout}
	scheme, addr := d.Config.Addr()
	var conn *ldap.Conn
	var err error
	if scheme == "ldaps" {
		conn, err = ldap.DialURL("ldaps://"+addr, ldap.DialWithDialer(dialer), ldap.DialWithTLSConfig(d.Config.TLSConfig()))
	} else {
		conn, err = ldap.DialURL("ldap://"+addr, ldap.DialWithDialer(dialer))
	}
	if err != nil {
		return nil, err
	}
	conn.SetTimeout(timeout)
	if d.Config.StartTLS() {
		if err := conn.StartTLS(d.Config.TLSConfig()); err != nil {
			conn.Close()
			return nil, fmt.Errorf("starttls: %w", err)
		}
	}
	return conn, nil
}

// acquire takes one of the provider's operation slots, waiting at most its timeout.
func (d *Directory) acquire(ctx context.Context) (func(), error) {
	t := time.NewTimer(d.Config.Timeout.D())
	defer t.Stop()
	select {
	case d.busy <- struct{}{}:
		return func() { <-d.busy }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-t.C:
		return nil, errBusy
	}
}

// service returns a connection bound as the service account (or anonymous).
func (d *Directory) service() (*ldap.Conn, error) {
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
	if d.Config.BindDN != "" {
		if err := c.Bind(d.Config.BindDN, d.Config.BindPassword); err != nil {
			c.Close()
			return nil, fmt.Errorf("service bind: %w", err)
		}
	}
	return c, nil
}

// release gives a service connection back (or closes it after an error).
func (d *Directory) release(c *ldap.Conn, failed bool) {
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

// Close closes the idle connections.
func (d *Directory) Close() {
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
func (d *Directory) withService(ctx context.Context, fn func(*ldap.Conn) error) error {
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
	d.release(c, err != nil && !errors.Is(err, ErrNoEntry) && !errors.Is(err, ErrAmbiguous))
	return err
}

// attributes are the attributes Gatehouse reads from a user entry.
func (d *Directory) attributes() []string {
	a := d.Config.Attributes
	out := []string{a.ID, a.Email, a.Name, "userAccountControl", "nsAccountLock"}
	if d.Config.Groups.MemberOf != "" {
		out = append(out, d.Config.Groups.MemberOf)
	}
	if d.Config.Groups.MemberUID != "" {
		out = append(out, d.Config.Groups.MemberUID)
	}
	for _, attr := range a.Custom {
		out = append(out, attr)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func (d *Directory) scope() int {
	if d.Config.Users.Scope == "one" {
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
func (d *Directory) userFilter(username string) string {
	var b strings.Builder
	b.WriteString("(&")
	b.WriteString(d.Config.Users.Filter)
	b.WriteString("(|")
	esc := ldap.EscapeFilter(username)
	for _, a := range d.Config.Users.UsernameAttributes {
		b.WriteString("(" + a + "=" + esc + ")")
	}
	b.WriteString("))")
	return b.String()
}

// Find looks up the entry a typed username names: ErrNoEntry for none, ErrAmbiguous for
// more than one.
func (d *Directory) Find(ctx context.Context, username string) (*Entry, error) {
	username, err := cleanUsername(username)
	if err != nil {
		return nil, ErrNoEntry
	}
	var entry *Entry
	err = d.withService(ctx, func(c *ldap.Conn) error {
		req := ldap.NewSearchRequest(d.Config.Users.BaseDN, d.scope(), ldap.NeverDerefAliases, 2, int(d.Config.Timeout.D().Seconds()), false,
			d.userFilter(username), d.attributes(), nil)
		res, err := c.Search(req)
		if ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
			return ErrAmbiguous
		}
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return ErrNoEntry
		}
		if err != nil {
			return err
		}
		switch len(res.Entries) {
		case 0:
			return ErrNoEntry
		case 1:
		default:
			return ErrAmbiguous
		}
		e, err := d.entry(res.Entries[0])
		if err != nil {
			return err
		}
		if d.Config.SearchesGroups() {
			if e.MemberOf, err = d.groupSearch(c, e); err != nil {
				return err
			}
		}
		entry = e
		return nil
	})
	return entry, err
}

// Authenticate binds as the entry with the password, on a connection of its own (never a
// pooled one, which stays the service account's). An empty password is refused here: many
// directories take it as an unauthenticated bind, which succeeds.
func (d *Directory) Authenticate(ctx context.Context, e *Entry, password string) (bool, error) {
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
func (d *Directory) entry(e *ldap.Entry) (*Entry, error) {
	a := d.Config.Attributes
	id := stableID(e.GetRawAttributeValue(a.ID), d.Config.IsActiveDirectory())
	if id == "" {
		return nil, fmt.Errorf("entry %s has no %s", e.DN, a.ID)
	}
	out := &Entry{DN: e.DN, ID: id, Email: strings.ToLower(strings.TrimSpace(e.GetAttributeValue(a.Email))),
		Name: strings.TrimSpace(e.GetAttributeValue(a.Name)), raw: e}
	if !mail.ValidAddress(out.Email) {
		out.Email = ""
	}
	if uac, err := strconv.ParseInt(e.GetAttributeValue("userAccountControl"), 10, 64); err == nil && uac&0x2 != 0 {
		out.Disabled = true // ACCOUNTDISABLE
	}
	if strings.EqualFold(e.GetAttributeValue("nsAccountLock"), "true") {
		out.Disabled = true
	}
	if d.Config.Groups.MemberOf != "" {
		out.MemberOf = e.GetAttributeValues(d.Config.Groups.MemberOf)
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
func (d *Directory) groupSearch(c *ldap.Conn, e *Entry) ([]string, error) {
	g := d.Config.Groups
	value := e.DN
	if g.MemberUID != "" {
		value = e.raw.GetAttributeValue(g.MemberUID)
		if value == "" {
			return nil, nil
		}
	}
	filter := "(&" + g.Filter + "(" + g.MemberAttribute + "=" + ldap.EscapeFilter(value) + "))"
	res, err := c.SearchWithPaging(ldap.NewSearchRequest(g.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0,
		int(d.Config.Timeout.D().Seconds()), false, filter, []string{"1.1"}, nil), 500)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(res.Entries))
	for _, ge := range res.Entries {
		out = append(out, ge.DN)
	}
	return out, nil
}

// MappedGroups are the Gatehouse groups an entry's directory groups map to.
func (d *Directory) MappedGroups(e *Entry) []string {
	var out []string
	for _, dn := range e.MemberOf {
		if g := d.Config.GroupFor(dn); g != "" && !slices.Contains(out, g) {
			out = append(out, g)
		}
	}
	slices.Sort(out)
	return out
}

// Values are the values of one of the entry's attributes, of those Config.Attributes names.
func (e *Entry) Values(attr string) []string { return e.raw.GetAttributeValues(attr) }

// All reads every entry the users filter finds, by ID, with the groups Config.Groups.Map names
// (MemberOf). skipped says which entries can't be used, and why.
func (d *Directory) All(ctx context.Context) (entries map[string]*Entry, skipped []error, err error) {
	entries = map[string]*Entry{}
	var groups map[string][]string // with a group search: member value -> group DNs
	err = d.withService(ctx, func(c *ldap.Conn) error {
		req := ldap.NewSearchRequest(d.Config.Users.BaseDN, d.scope(), ldap.NeverDerefAliases, 0, 0, false, d.Config.Users.Filter, d.attributes(), nil)
		res, err := c.SearchWithPaging(req, uint32(d.Config.Sync.PageSize))
		if err != nil {
			return err
		}
		for _, raw := range res.Entries {
			e, err := d.entry(raw)
			if err != nil {
				skipped = append(skipped, err)
				continue
			}
			entries[e.ID] = e
		}
		if d.Config.SearchesGroups() && len(d.Config.Groups.Map) > 0 {
			groups, err = d.members(c)
		}
		return err
	})
	if err != nil {
		return nil, skipped, err
	}
	if groups != nil {
		for _, e := range entries {
			key := config.NormalizeDN(e.DN)
			if d.Config.Groups.MemberUID != "" {
				key = e.raw.GetAttributeValue(d.Config.Groups.MemberUID)
			}
			e.MemberOf = groups[key]
		}
	}
	return entries, skipped, nil
}

// members reads the mapped groups: the DNs of each member's, by what the group lists it as.
func (d *Directory) members(c *ldap.Conn) (map[string][]string, error) {
	g := d.Config.Groups
	res, err := c.SearchWithPaging(ldap.NewSearchRequest(g.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		g.Filter, []string{g.MemberAttribute}, nil), uint32(d.Config.Sync.PageSize))
	if err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for _, ge := range res.Entries {
		if d.Config.GroupFor(ge.DN) == "" {
			continue
		}
		for _, m := range ge.GetAttributeValues(g.MemberAttribute) {
			key := m
			if g.MemberUID == "" {
				key = config.NormalizeDN(m)
			}
			out[key] = append(out[key], ge.DN)
		}
	}
	return out, nil
}
