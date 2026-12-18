package config

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// Runtime-managed configuration: clients, resources and realm roles kept in the database
// and changed through the admin API and the CLI, beside the ones the config file defines.
// The config file stays the source of what it defines (read-only through the API); the
// two kinds share one namespace. Each runtime entity is checked by the same functions as
// a configured one (finishClient, finishResource, finishRole, ...), and a new snapshot of
// the realm's configuration is built with them (WithRuntime); the server swaps snapshots
// when the database's version of them changes.
//
// Upstreams and realms are not runtime-managed: an upstream's client secret would have to
// be kept decryptable in the database, and a realm brings its own routes, signing keys and
// cookies, which the server sets up once at start (its HTTP routes can't be removed from a
// running mux, and each realm's keys live in its own directory).

// Entity kinds.
const (
	KindClient   = "client"
	KindResource = "resource"
	KindRole     = "role"
)

// Sources of an entity, as the admin API reports them.
const (
	SourceConfig   = "config"
	SourceDatabase = "database"
)

// Runtime are the entities defined at run time. Each is freshly decoded (WithRuntime
// normalizes them in place).
type Runtime struct {
	Resources []*Resource
	Clients   []*Client
	Roles     RoleSet
}

// RuntimeError is a runtime entity that doesn't fit the configuration.
type RuntimeError struct {
	Kind, Name string
	Err        error
}

func (e *RuntimeError) Error() string {
	if msg := e.Err.Error(); strings.HasPrefix(msg, e.Kind+" "+e.Name+":") { // the check named it already
		return msg
	}
	return e.Kind + " " + e.Name + ": " + e.Err.Error()
}
func (e *RuntimeError) Unwrap() error { return e.Err }

// ErrDefinedInConfig is a runtime entity with the name of a configured one.
var ErrDefinedInConfig = errors.New("is defined in the config file: change it there")

// runtimeNames are the names of a snapshot's runtime entities, by kind.
type runtimeNames map[string]map[string]bool

// RuntimeChosen reports whether admin.runtime_config is set to true, not just left unset:
// then new clients, resources and roles go in the database even where the server can edit
// its config file.
func (c *Config) RuntimeChosen() bool {
	if c.Admin.RuntimeConfig != nil {
		return *c.Admin.RuntimeConfig
	}
	return c.serverAdmin != nil && c.serverAdmin.RuntimeConfig != nil && *c.serverAdmin.RuntimeConfig
}

// RuntimeEnabled reports whether clients, resources and roles may be managed at run time
// (admin.runtime_config, default true).
func (c *Config) RuntimeEnabled() bool {
	if c.Admin.RuntimeConfig != nil {
		return *c.Admin.RuntimeConfig
	}
	if c.serverAdmin != nil && c.serverAdmin.RuntimeConfig != nil {
		return *c.serverAdmin.RuntimeConfig
	}
	return true
}

// Source is where an entity of this snapshot comes from: "config", "database" or "" (none).
func (c *Config) Source(kind, name string) string {
	if c.runtime[kind][name] {
		return SourceDatabase
	}
	switch kind {
	case KindClient:
		if c.clients[name] != nil {
			return SourceConfig
		}
	case KindResource:
		if c.Resource(name) != nil {
			return SourceConfig
		}
	case KindRole:
		if c.Roles.Has(name) {
			return SourceConfig
		}
	}
	return ""
}

// WithRuntime returns a snapshot of the configuration with the runtime entities added. c
// is the configuration as loaded from the file and is not changed. With strict, the first
// entity that doesn't fit is an error and no snapshot is returned (a change through the
// admin API is checked this way); without, entities that don't fit are left out and
// reported (the database may hold one that no longer fits, after two concurrent changes
// on different instances, or a config file change).
func (c *Config) WithRuntime(rt Runtime, strict bool) (*Config, []*RuntimeError) {
	n := *c
	n.Clients = slices.Clone(c.Clients)
	n.Resources = slices.Clone(c.Resources)
	n.Roles = maps.Clone(c.Roles)
	if n.Roles == nil {
		n.Roles = RoleSet{}
	}
	n.clients = maps.Clone(c.clients)
	n.resources = maps.Clone(c.resources)
	n.introspectors = maps.Clone(c.introspectors)
	if n.introspectors == nil {
		n.introspectors = map[string]string{}
	}
	n.keptUpstreamClaims = slices.Clone(c.keptUpstreamClaims)
	n.runtime = runtimeNames{KindClient: {}, KindResource: {}, KindRole: {}}
	var errs []*RuntimeError
	fail := func(kind, name string, err error) bool {
		errs = append(errs, &RuntimeError{kind, name, err})
		return strict
	}

	for _, r := range rt.Resources {
		if err := n.addRuntimeResource(r); err != nil && fail(KindResource, r.URL, err) {
			return nil, errs
		}
	}

	// Roles may include each other in any order: add those whose includes are there, until
	// no more can be added.
	pending := map[string]*Role{}
	for _, name := range rt.Roles.names() {
		if c.Roles.Has(name) {
			if fail(KindRole, name, ErrDefinedInConfig) {
				return nil, errs
			}
			continue
		}
		r, err := finishRole(name, rt.Roles[name])
		if err != nil {
			if fail(KindRole, name, err) {
				return nil, errs
			}
			continue
		}
		pending[name] = r
	}
	for len(pending) > 0 {
		added := false
		for _, name := range slices.Sorted(maps.Keys(pending)) {
			r := pending[name]
			if !slices.ContainsFunc(r.Includes, func(inc string) bool { return !n.Roles.Has(inc) && pending[inc] != nil }) {
				n.Roles[name] = r
				delete(pending, name)
				if err := n.Roles.checkIncludes(); err != nil {
					delete(n.Roles, name)
					if fail(KindRole, name, err) {
						return nil, errs
					}
					continue
				}
				n.runtime[KindRole][name] = true
				added = true
			}
		}
		if !added { // what is left includes each other in a cycle
			for _, name := range slices.Sorted(maps.Keys(pending)) {
				n.Roles[name] = pending[name]
			}
			err := n.Roles.checkIncludes()
			for _, name := range slices.Sorted(maps.Keys(pending)) {
				delete(n.Roles, name)
				if fail(KindRole, name, err) {
					return nil, errs
				}
			}
			break
		}
	}

	var added []*Client
	for _, cl := range rt.Clients {
		if err := n.addRuntimeClient(cl); err != nil {
			if fail(KindClient, cl.ID, err) {
				return nil, errs
			}
			continue
		}
		added = append(added, cl)
	}
	// Token exchange policies name other clients, once every client is known.
	for _, cl := range added {
		if err := n.finishTokenExchange(cl); err != nil {
			delete(n.clients, cl.ID)
			delete(n.runtime[KindClient], cl.ID)
			n.Clients = slices.DeleteFunc(n.Clients, func(x *Client) bool { return x == cl })
			if fail(KindClient, cl.ID, err) {
				return nil, errs
			}
		}
	}
	return &n, errs
}

func (n *Config) addRuntimeResource(r *Resource) error {
	if r == nil {
		return errors.New("empty")
	}
	if r.Introspection != nil && r.Introspection.SecretFile != "" {
		return errors.New("introspection: secret_file is for the config file")
	}
	if err := n.finishResource(r); err != nil {
		return err
	}
	if n.resources[r.URL] != nil {
		if n.runtime[KindResource][r.URL] {
			return fmt.Errorf("resource %s is defined twice", r.URL)
		}
		return fmt.Errorf("resource %s %w", r.URL, ErrDefinedInConfig)
	}
	if err := n.normalizeResourceAlg(r); err != nil {
		return err
	}
	if err := n.finishResourceAuthz(r); err != nil {
		return err
	}
	if err := n.finishIntrospector(r, ""); err != nil {
		return err
	}
	n.resources[r.URL] = r
	n.Resources = append(n.Resources, r)
	n.runtime[KindResource][r.URL] = true
	return nil
}

func (n *Config) addRuntimeClient(cl *Client) error {
	if cl == nil {
		return errors.New("empty")
	}
	if cl.SecretFile != "" {
		return errors.New("secret_file is for the config file")
	}
	if n.clients[cl.ID] != nil {
		if n.runtime[KindClient][cl.ID] {
			return fmt.Errorf("client %s is defined twice", cl.ID)
		}
		return fmt.Errorf("client %s %w", cl.ID, ErrDefinedInConfig)
	}
	if _, taken := n.introspectors[cl.ID]; taken {
		return fmt.Errorf("client %s: the ID is a resource's introspection client_id", cl.ID)
	}
	if err := n.finishClient(cl, ""); err != nil {
		return err
	}
	if err := n.normalizeClientAlg(cl); err != nil {
		return err
	}
	if err := n.finishClientAuthz(cl); err != nil {
		return err
	}
	n.clients[cl.ID] = cl
	n.Clients = append(n.Clients, cl)
	n.runtime[KindClient][cl.ID] = true
	return nil
}
