package config

import (
	"fmt"
	"net/url"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// Realms (tenants). A configuration without a realms list is one realm, "default". With
// one, each entry is a realm with its own issuer, signing keys, clients, resources, roles
// and users, and every other setting at the top level is inherited by each realm, which can
// override it: mappings are merged key by key, anything else (a list, a value) is replaced.
//
//	listen: ":8080"
//	smtp: {host: smtp.example.com, from: id@example.com}
//	upstreams: [{id: google, ...}]
//	realms:
//	  - id: default
//	    issuer: https://id.example.com
//	    clients: [...]
//	  - id: acme
//	    issuer: https://id.example.com/realms/acme   # or https://acme.id.example.com
//	    local: {signup: open}
//	    clients: [...]

// DefaultRealm is the realm of a configuration without realms (and of data written before
// realms existed).
const DefaultRealm = "default"

// serverKeys are settings of the server as a whole: top level only, never in a realm.
var serverKeys = []string{"listen", "data_dir", "database", "trusted_proxies", "rate_limits", "secret_key_file", "mtls", "redis", "metrics", "telemetry", "realms"}

// serverUIKeys are the ui settings that belong to the server; ui.theme is per realm.
var serverUIKeys = []string{"dir", "themes_dir"}

// realmKeys are settings that only make sense in a realm: with a realms list they are
// refused at the top level rather than copied into every realm.
var realmKeys = []string{"issuer", "clients", "resources", "roles", "groups", "saml", "saml_service_providers"}

// realmSigningKeys are the signing settings that are a realm's own (its keys).
var realmSigningKeys = []string{"keys_dir", "previous_keys"}

var realmIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// ReservedSegments are the first path segments of the routes under an issuer. A realm whose
// issuer is under another realm's on the same host can't start with one of them, or its
// routes and the other realm's would be the same.
var ReservedSegments = []string{".well-known", "jwks.json", "authorize", "token", "revoke", "userinfo", "logout",
	"register", "login", "callback", "account", "resume", "api", "theme", "ui", "admin", "healthz", "introspect", "device_authorization", "device", "par", "bc-authorize", "readyz", "scim", "saml"}

// RealmID is the realm this configuration is for.
func (c *Config) RealmID() string { return c.realmID }

// Realms lists every realm, in the order configured. A configuration without a realms list
// has one, itself.
func (c *Config) Realms() []*Config {
	if len(c.realms) == 0 {
		return []*Config{c}
	}
	return c.realms
}

// Realm returns the realm with this id, or nil.
func (c *Config) Realm(id string) *Config {
	for _, r := range c.Realms() {
		if r.realmID == id {
			return r
		}
	}
	return nil
}

// HasRealmsList reports whether the configuration lists realms (even only one).
func (c *Config) HasRealmsList() bool { return len(c.realms) > 0 }

// AdminEnabled reports whether the realm's admin API is on: the realm has an admin token,
// or the server has one for every realm.
func (c *Config) AdminEnabled() bool {
	return c.Admin.Enabled() || c.serverAdmin != nil && c.serverAdmin.Enabled()
}

// AdminCheck accepts the realm's admin token or the server-wide one.
func (c *Config) AdminCheck(token string) bool {
	return c.Admin.Check(token) || c.serverAdmin != nil && c.serverAdmin.Check(token)
}

// parseRealms builds each realm of a configuration with a realms list.
func parseRealms(root *yaml.Node, realmsNode *yaml.Node, baseDir string) (*Config, error) {
	if realmsNode.Kind != yaml.SequenceNode || len(realmsNode.Content) == 0 {
		return nil, fmt.Errorf("line %d: realms: list at least one realm", realmsNode.Line)
	}
	// What each realm inherits: the top level without the realms list, the settings only
	// a realm has, and the server-wide admin token.
	if err := noDuplicateKeys(root); err != nil {
		return nil, err
	}
	inherited := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	var adminNode *yaml.Node
	for i := 0; i+1 < len(root.Content); i += 2 {
		k, v := root.Content[i], resolve(root.Content[i+1])
		switch {
		case k.Value == "realms":
			continue
		case k.Value == "admin":
			adminNode = v
			continue
		case slices.Contains(realmKeys, k.Value):
			return nil, fmt.Errorf("line %d: %s belongs in each realm when realms are listed", k.Line, k.Value)
		case k.Value == "signing" && v.Kind == yaml.MappingNode:
			for j := 0; j+1 < len(v.Content); j += 2 {
				if sk := v.Content[j]; slices.Contains(realmSigningKeys, sk.Value) {
					return nil, fmt.Errorf("line %d: signing.%s belongs in each realm when realms are listed (each realm has its own keys)", sk.Line, sk.Value)
				}
			}
		}
		inherited.Content = append(inherited.Content, k, v)
	}
	var serverAdmin *Admin
	if adminNode != nil {
		serverAdmin = &Admin{}
		if err := adminNode.Decode(serverAdmin); err != nil {
			return nil, fmt.Errorf("admin: %w", err)
		}
		if err := serverAdmin.finish(baseDir); err != nil {
			return nil, fmt.Errorf("admin: %w", err)
		}
	}

	var realms []*Config
	for _, entry := range realmsNode.Content {
		entry = resolve(entry)
		if entry.Kind != yaml.MappingNode {
			return nil, fmt.Errorf("line %d: each realm is a mapping with an id and an issuer", entry.Line)
		}
		id, own, err := realmEntry(entry)
		if err != nil {
			return nil, err
		}
		merged := merge(inherited, own)
		var c Config
		if err := merged.Decode(&c); err != nil {
			return nil, fmt.Errorf("realm %s: %w", id, err)
		}
		c.realmID = id
		c.serverAdmin = serverAdmin
		if err := c.finish(baseDir); err != nil {
			return nil, fmt.Errorf("realm %s: %w", id, err)
		}
		realms = append(realms, &c)
	}
	if err := checkRealms(realms); err != nil {
		return nil, err
	}
	for _, r := range realms {
		r.realms = realms
	}
	return realms[0], nil
}

// checkRealmsFields is checkKnownFields for a configuration with a realms list: the top
// level, and each realm, are a Config (with an id).
func checkRealmsFields(root, realmsNode *yaml.Node) error {
	cfg := reflect.TypeOf(Config{})
	top := &yaml.Node{Kind: yaml.MappingNode}
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value != "realms" {
			top.Content = append(top.Content, root.Content[i], root.Content[i+1])
		}
	}
	if err := checkKnownFields(top, cfg, ""); err != nil {
		return err
	}
	for _, e := range realmsNode.Content {
		e = resolve(e)
		if e.Kind != yaml.MappingNode {
			continue
		}
		own := &yaml.Node{Kind: yaml.MappingNode}
		for i := 0; i+1 < len(e.Content); i += 2 {
			if e.Content[i].Value != "id" {
				own.Content = append(own.Content, e.Content[i], e.Content[i+1])
			}
		}
		if err := checkKnownFields(own, cfg, "realms."); err != nil {
			return err
		}
	}
	return nil
}

// realmEntry checks one realms entry and returns its id and its settings without the id.
func realmEntry(entry *yaml.Node) (string, *yaml.Node, error) {
	own := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Line: entry.Line}
	id := ""
	if err := noDuplicateKeys(entry); err != nil {
		return "", nil, err
	}
	for i := 0; i+1 < len(entry.Content); i += 2 {
		k, v := entry.Content[i], resolve(entry.Content[i+1])
		switch {
		case k.Value == "id":
			if v.Kind != yaml.ScalarNode || !realmIDRe.MatchString(v.Value) {
				return "", nil, fmt.Errorf("line %d: realm id: use 1-63 lowercase letters, digits, - and _, starting with a letter or digit", v.Line)
			}
			id = v.Value
			continue
		case slices.Contains(serverKeys, k.Value):
			return "", nil, fmt.Errorf("line %d: %s is a setting of the whole server: set it at the top level, not in a realm", k.Line, k.Value)
		case k.Value == "ui" && v.Kind == yaml.MappingNode:
			for j := 0; j+1 < len(v.Content); j += 2 {
				if uk := v.Content[j]; slices.Contains(serverUIKeys, uk.Value) {
					return "", nil, fmt.Errorf("line %d: ui.%s is a setting of the whole server: set it at the top level, not in a realm", uk.Line, uk.Value)
				}
			}
		}
		own.Content = append(own.Content, k, v)
	}
	if id == "" {
		return "", nil, fmt.Errorf("line %d: each realm needs an id", entry.Line)
	}
	return id, own, nil
}

// checkRealms checks what realms must not share: ids, issuers, keys and routes.
func checkRealms(realms []*Config) error {
	ids, issuers, keyDirs := map[string]bool{}, map[string]string{}, map[string]string{}
	for _, r := range realms {
		if ids[r.realmID] {
			return fmt.Errorf("duplicate realm %q", r.realmID)
		}
		ids[r.realmID] = true
		if other, dup := issuers[r.Issuer]; dup {
			return fmt.Errorf("realms %s and %s have the same issuer", other, r.realmID)
		}
		issuers[r.Issuer] = r.realmID
		dir := filepath.Clean(r.Signing.KeysDir)
		if other, dup := keyDirs[dir]; dup {
			return fmt.Errorf("realms %s and %s use the same signing.keys_dir: each realm signs with its own keys", other, r.realmID)
		}
		keyDirs[dir] = r.realmID
	}
	for _, a := range realms {
		for _, b := range realms {
			if a == b {
				continue
			}
			// Requests are told apart by host name and path, not by port.
			ua, _ := url.Parse(a.Issuer)
			ub, _ := url.Parse(b.Issuer)
			if ua.Hostname() != ub.Hostname() {
				continue
			}
			if ua.Path == ub.Path {
				return fmt.Errorf("realms %s and %s have the same host name and path: realms are told apart by host name and path, not by port", a.realmID, b.realmID)
			}
			rest, ok := strings.CutPrefix(ub.Path, ua.Path+"/")
			if !ok {
				continue
			}
			if first, _, _ := strings.Cut(rest, "/"); slices.Contains(ReservedSegments, first) {
				return fmt.Errorf("realm %s: its issuer path %q is under realm %s's, where /%s is one of %s's own routes: choose another path",
					b.realmID, ub.Path, a.realmID, first, a.realmID)
			}
		}
	}
	return nil
}

// noDuplicateKeys refuses a mapping that names a key twice, at any depth, as the strict
// decoder does: merging would otherwise keep one of the two silently.
func noDuplicateKeys(n *yaml.Node) error {
	n = resolve(n)
	if n == nil {
		return nil
	}
	if n.Kind == yaml.MappingNode {
		seen := map[string]bool{}
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i]
			if seen[k.Value] {
				return fmt.Errorf("line %d: %s is set twice", k.Line, k.Value)
			}
			seen[k.Value] = true
		}
	}
	for _, c := range n.Content {
		if err := noDuplicateKeys(c); err != nil {
			return err
		}
	}
	return nil
}

// resolve follows a YAML alias to the node it names.
func resolve(n *yaml.Node) *yaml.Node {
	for n != nil && n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	return n
}

// merge returns over laid on base: mappings are merged key by key (recursively), anything
// else in over replaces what base has. Neither node is changed.
func merge(base, over *yaml.Node) *yaml.Node {
	base, over = resolve(base), resolve(over)
	if base == nil {
		return over
	}
	if over == nil {
		return base
	}
	if base.Kind != yaml.MappingNode || over.Kind != yaml.MappingNode {
		return over
	}
	out := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Line: over.Line, Column: over.Column}
	overVal := map[string]*yaml.Node{}
	for i := 0; i+1 < len(over.Content); i += 2 {
		overVal[over.Content[i].Value] = over.Content[i+1]
	}
	seen := map[string]bool{}
	for i := 0; i+1 < len(base.Content); i += 2 {
		k := base.Content[i]
		v := base.Content[i+1]
		if ov, ok := overVal[k.Value]; ok {
			v = merge(v, ov)
		}
		seen[k.Value] = true
		out.Content = append(out.Content, k, v)
	}
	for i := 0; i+1 < len(over.Content); i += 2 {
		if k := over.Content[i]; !seen[k.Value] {
			out.Content = append(out.Content, k, over.Content[i+1])
		}
	}
	return out
}

// checkKnownFields reports a key that matches no field, as the strict decoder does, but
// with the line of the original document (the realms are decoded from merged nodes, which
// the strict decoder can't take).
func checkKnownFields(n *yaml.Node, t reflect.Type, path string) error {
	n = resolve(n)
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if n == nil {
		return nil
	}
	switch t.Kind() {
	case reflect.Struct:
		if n.Kind != yaml.MappingNode {
			return nil // the decoder reports the type mismatch
		}
		fields := map[string]reflect.Type{}
		var addFields func(t reflect.Type)
		addFields = func(t reflect.Type) {
			for i := 0; i < t.NumField(); i++ {
				f := t.Field(i)
				name, opts, _ := strings.Cut(f.Tag.Get("yaml"), ",")
				if opts == "inline" && f.Type.Kind() == reflect.Struct {
					addFields(f.Type)
					continue
				}
				if name == "" {
					name = strings.ToLower(f.Name) // yaml.v3's default
				}
				if name != "-" && f.IsExported() {
					fields[name] = f.Type
				}
			}
		}
		addFields(t)
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i]
			if k.Value == "<<" {
				return fmt.Errorf("line %d: merge keys (<<) are not supported", k.Line)
			}
			ft, ok := fields[k.Value]
			if !ok {
				return fmt.Errorf("line %d: field %s%s not found", k.Line, path, k.Value)
			}
			if err := checkKnownFields(n.Content[i+1], ft, path+k.Value+"."); err != nil {
				return err
			}
		}
	case reflect.Slice:
		if n.Kind != yaml.SequenceNode {
			return nil
		}
		for _, e := range n.Content {
			if err := checkKnownFields(e, t.Elem(), path); err != nil {
				return err
			}
		}
	case reflect.Map:
		if n.Kind != yaml.MappingNode {
			return nil
		}
		for i := 0; i+1 < len(n.Content); i += 2 {
			if err := checkKnownFields(n.Content[i+1], t.Elem(), path+n.Content[i].Value+"."); err != nil {
				return err
			}
		}
	}
	return nil
}

// RestartKeys are the server settings a running server can't apply (its listeners, its
// database and the key that encrypts it, its telemetry): a change needs a restart.
var RestartKeys = []string{"listen", "data_dir", "database", "secret_key_file", "metrics", "telemetry"}

// SettingKeys are the config file's top-level settings, in the order of the Config type.
func SettingKeys() []string {
	t := reflect.TypeOf(Config{})
	var keys []string
	for i := range t.NumField() {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("yaml"), ",")
		if name != "" && name != "-" {
			keys = append(keys, name)
		}
	}
	return keys
}

// IsServerKey reports whether a top-level setting is the server's, never a realm's.
func IsServerKey(k string) bool { return slices.Contains(serverKeys, k) }

// IsRealmKey reports whether a setting is only ever a realm's own (with a realms list, it
// is refused at the top level).
func IsRealmKey(k string) bool { return slices.Contains(realmKeys, k) }
