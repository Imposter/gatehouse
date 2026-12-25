package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/limits"
	"github.com/Imposter/gatehouse/internal/store"
)

// Runtime-managed clients, resources and realm roles (config/runtime.go): kept in the
// database, changed through the admin API and the CLI, and swapped into the server's
// configuration snapshot (Server.conf) whenever the database's version changes. Every
// instance polls the version (one indexed row) every few seconds, and with Redis also
// hears of a change at once on a channel, so a change takes effect everywhere without a
// restart.

// configSyncEvery is how often an instance reads the runtime configuration's version.
const configSyncEvery = 2 * time.Second

type runtimeState struct {
	mu      sync.Mutex // one reload at a time
	loaded  bool
	version int64
	every   time.Duration
	// problems are the runtime entities that don't fit the configuration (left out).
	problems []*config.RuntimeError
}

// runtimeClientID is what a runtime-defined client's ID looks like (it goes in URLs).
var runtimeClientID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

// decodeStrict decodes JSON into v, refusing fields v doesn't have.
func decodeStrict(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data after the definition")
	}
	return nil
}

// runtimeOf decodes the database's entities into fresh config values.
func runtimeOf(ents []*store.ConfigEntity) (config.Runtime, []*config.RuntimeError) {
	rt := config.Runtime{Roles: config.RoleSet{}}
	var bad []*config.RuntimeError
	for _, e := range ents {
		switch e.Kind {
		case config.KindClient:
			var cl config.Client
			if err := decodeStrict([]byte(e.Spec), &cl); err != nil {
				bad = append(bad, &config.RuntimeError{Kind: e.Kind, Name: e.Name, Err: err})
				continue
			}
			cl.SecretHash = e.SecretHash
			rt.Clients = append(rt.Clients, &cl)
		case config.KindResource:
			var r config.Resource
			if err := decodeStrict([]byte(e.Spec), &r); err != nil {
				bad = append(bad, &config.RuntimeError{Kind: e.Kind, Name: e.Name, Err: err})
				continue
			}
			if r.Introspection != nil {
				r.Introspection.SecretHash = e.SecretHash
			}
			rt.Resources = append(rt.Resources, &r)
		case config.KindRole:
			var r config.Role
			if err := decodeStrict([]byte(e.Spec), &r); err != nil {
				bad = append(bad, &config.RuntimeError{Kind: e.Kind, Name: e.Name, Err: err})
				continue
			}
			rt.Roles[e.Name] = &r
		}
	}
	return rt, bad
}

// themeProblems are the runtime clients and resources that name a theme the server
// doesn't have (the config package doesn't know the themes); they are left out of rt.
func (s *Server) themeProblems(rt *config.Runtime) []*config.RuntimeError {
	var bad []*config.RuntimeError
	rt.Clients = slices.DeleteFunc(rt.Clients, func(c *config.Client) bool {
		if c.Theme != "" && !s.themes.Has(c.Theme) {
			bad = append(bad, &config.RuntimeError{Kind: config.KindClient, Name: c.ID, Err: fmt.Errorf("theme %s is not defined", c.Theme)})
			return true
		}
		return false
	})
	rt.Resources = slices.DeleteFunc(rt.Resources, func(r *config.Resource) bool {
		if r.Theme != "" && !s.themes.Has(r.Theme) {
			bad = append(bad, &config.RuntimeError{Kind: config.KindResource, Name: r.URL, Err: fmt.Errorf("theme %s is not defined", r.Theme)})
			return true
		}
		return false
	})
	return bad
}

// build makes a snapshot from the database's entities, leaving out those that don't fit.
func (s *Server) build(ents []*store.ConfigEntity) (*config.Config, []*config.RuntimeError) {
	if len(ents) == 0 {
		return s.base, nil // the configuration as loaded, itself
	}
	rt, bad := runtimeOf(ents)
	bad = append(bad, s.themeProblems(&rt)...)
	snap, errs := s.base.WithRuntime(rt, false)
	return snap, append(bad, errs...)
}

// reloadRuntime swaps in the database's runtime configuration if its version changed
// (or always, with force).
func (s *Server) reloadRuntime(ctx context.Context, force bool) error {
	if !s.base.RuntimeEnabled() {
		return nil
	}
	s.runtime.mu.Lock()
	defer s.runtime.mu.Unlock()
	if s.runtime.loaded && !force {
		v, err := s.store.ConfigVersion(ctx)
		if err != nil {
			return err
		}
		if v == s.runtime.version {
			return nil
		}
	}
	v, ents, err := s.store.ConfigState(ctx)
	if err != nil {
		return err
	}
	snap, problems := s.build(ents)
	for _, p := range problems {
		s.log.Warn("a runtime-defined entity doesn't fit the configuration; it is left out", "kind", p.Kind, "name", p.Name, "err", p.Err)
	}
	s.conf.Store(snap)
	s.runtime.loaded, s.runtime.version, s.runtime.problems = true, v, problems
	return nil
}

// configChannel is the Redis channel a change is announced on.
func (s *Server) configChannel() string {
	return s.shared.Prefix() + "config:" + s.Realm()
}

// announceConfig tells the other instances (through Redis, when configured) to reload.
func (s *Server) announceConfig(ctx context.Context) {
	if s.shared == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, limits.RedisTimeout)
	defer cancel()
	if err := s.shared.Client().Publish(ctx, s.configChannel(), "changed").Err(); err != nil {
		s.sharedFailed(err) // the other instances' polling notices the change within seconds
	}
}

// RunConfigSync keeps the runtime configuration current until ctx is done: it polls the
// version, and with Redis also listens for announced changes.
func (s *Server) RunConfigSync(ctx context.Context) {
	if !s.base.RuntimeEnabled() {
		return
	}
	every := s.runtime.every
	if every <= 0 {
		every = configSyncEvery
	}
	var heard <-chan struct{}
	if s.shared != nil {
		ch := make(chan struct{}, 1)
		heard = ch
		go func() {
			sub := s.shared.Client().Subscribe(ctx, s.configChannel())
			defer sub.Close()
			for {
				if _, err := sub.ReceiveMessage(ctx); err != nil {
					if ctx.Err() != nil {
						return
					}
					select { // Redis is away: the polling goes on meanwhile
					case <-ctx.Done():
						return
					case <-time.After(limits.RedisPause):
					}
					continue
				}
				select {
				case ch <- struct{}{}:
				default:
				}
			}
		}()
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-heard:
		}
		if err := s.reloadRuntime(ctx, false); err != nil && ctx.Err() == nil {
			s.dbWarn("runtime configuration not read", err)
		}
	}
}

// ---- the entities, as the admin API and the CLI show them ------------------------------

// Entity is a client, resource or realm role, configured or runtime-defined.
type Entity struct {
	Kind   string `json:"kind"`
	Name   string `json:"name"`
	Source string `json:"source"` // "config" (read-only here) or "database"
	// Spec is the definition, in the config file's shape (without secrets).
	Spec json.RawMessage `json:"spec"`
	// HasSecret: the client (or the resource's introspection) has a secret.
	HasSecret bool   `json:"has_secret"`
	CreatedAt int64  `json:"created_at,omitempty"`
	UpdatedAt int64  `json:"updated_at,omitempty"`
	CreatedBy string `json:"created_by,omitempty"`
	UpdatedBy string `json:"updated_by,omitempty"`
	// Problem is why a database entity is left out of the configuration, if it is.
	Problem string `json:"problem,omitempty"`
}

// EntityChange is the answer to a change: the entity, and a secret made for it, shown
// this once (only its hash is kept).
type EntityChange struct {
	Entity *Entity `json:"entity"`
	Secret string  `json:"secret,omitempty"`
}

func kindOK(kind string) bool {
	return kind == config.KindClient || kind == config.KindResource || kind == config.KindRole
}

// Entities lists the realm's entities of a kind: configured, then from the database.
func (s *Server) Entities(ctx context.Context, kind string) ([]*Entity, error) {
	if !kindOK(kind) {
		return nil, store.ErrNotFound
	}
	out := []*Entity{}
	base := s.base
	switch kind {
	case config.KindClient:
		for _, c := range base.Clients {
			out = append(out, entityOf(kind, c.ID, config.SourceConfig, c, c.SecretHash != "" || c.SecretFile != ""))
		}
	case config.KindResource:
		for _, r := range base.Resources {
			out = append(out, entityOf(kind, r.URL, config.SourceConfig, r, r.Introspection != nil))
		}
	case config.KindRole:
		names := make([]string, 0, len(base.Roles))
		for n := range base.Roles {
			names = append(names, n)
		}
		slices.Sort(names)
		for _, n := range names {
			out = append(out, entityOf(kind, n, config.SourceConfig, base.Roles[n], false))
		}
	}
	if !base.RuntimeEnabled() {
		return out, nil
	}
	_, ents, err := s.store.ConfigState(ctx)
	if err != nil {
		return nil, err
	}
	s.runtime.mu.Lock()
	problems := s.runtime.problems
	s.runtime.mu.Unlock()
	for _, e := range ents {
		if e.Kind != kind {
			continue
		}
		x := &Entity{Kind: e.Kind, Name: e.Name, Source: config.SourceDatabase, Spec: json.RawMessage(e.Spec), HasSecret: e.SecretHash != "",
			CreatedAt: e.CreatedAt, UpdatedAt: e.UpdatedAt, CreatedBy: e.CreatedBy, UpdatedBy: e.UpdatedBy}
		for _, p := range problems {
			if p.Kind == e.Kind && p.Name == e.Name {
				x.Problem = p.Err.Error()
			}
		}
		out = append(out, x)
	}
	return out, nil
}

// EntityByName returns one entity.
func (s *Server) EntityByName(ctx context.Context, kind, name string) (*Entity, error) {
	list, err := s.Entities(ctx, kind)
	if err != nil {
		return nil, err
	}
	name = entityName(kind, name)
	for _, e := range list {
		if e.Name == name {
			return e, nil
		}
	}
	return nil, store.ErrNotFound
}

func entityOf(kind, name, source string, v any, secret bool) *Entity {
	raw, _ := json.Marshal(v)
	return &Entity{Kind: kind, Name: name, Source: source, Spec: raw, HasSecret: secret}
}

// entityName is a name as entities are keyed: a resource by its canonical URL.
func entityName(kind, name string) string {
	if kind == config.KindResource {
		if u, err := config.CanonicalURL(name); err == nil {
			return u
		}
	}
	return name
}

// specOf decodes a definition from the API or CLI into a fresh entity, and returns its
// name, the definition to store and whether the entity needs a secret.
func specOf(kind, name string, raw []byte) (string, string, bool, error) {
	bad := func(msg string) (string, string, bool, error) {
		return "", "", false, refused(http.StatusBadRequest, "invalid_definition", msg)
	}
	var v any
	needsSecret := false
	switch kind {
	case config.KindClient:
		var c config.Client
		if err := decodeStrict(raw, &c); err != nil {
			return bad(err.Error())
		}
		if name == "" {
			name = c.ID
		}
		if c.ID == "" {
			c.ID = name
		}
		if c.ID != name {
			return bad("client_id doesn't match the client being changed")
		}
		if !runtimeClientID.MatchString(name) {
			return bad("a client_id is letters, digits and . _ : - (up to 128)")
		}
		m := c.TokenEndpointAuthMethod
		needsSecret = m == config.AuthSecretBasic || m == config.AuthSecretPost
		v = &c
	case config.KindResource:
		var r config.Resource
		if err := decodeStrict(raw, &r); err != nil {
			return bad(err.Error())
		}
		if name != "" && entityName(kind, r.URL) != entityName(kind, name) {
			return bad("url doesn't match the resource being changed")
		}
		u, err := config.CanonicalURL(r.URL)
		if err != nil {
			return bad("url: " + err.Error())
		}
		name, r.URL = u, u
		needsSecret = r.Introspection != nil
		v = &r
	case config.KindRole:
		var r config.Role
		if err := decodeStrict(raw, &r); err != nil {
			return bad(err.Error())
		}
		if name == "" {
			return bad("a role needs a name")
		}
		v = &r
	default:
		return "", "", false, store.ErrNotFound
	}
	out, err := json.Marshal(v)
	if err != nil {
		return bad(err.Error())
	}
	return name, string(out), needsSecret, nil
}

// entityChange describes one change for the audit log and webhooks.
func entityEvent(kind, what string) string { return kind + "_" + what }

// PutEntity creates (create) or replaces a runtime-defined entity. The definition is the
// config file's shape as JSON; for a role, name is the role's name. A client using
// client_secret_basic or _post gets a secret, as does a resource with introspection: made
// here and returned this once.
func (s *Server) PutEntity(ctx context.Context, kind, name string, raw []byte, create bool, by string) (*EntityChange, error) {
	if !kindOK(kind) {
		return nil, store.ErrNotFound
	}
	if file, err := s.toFile(ctx, kind, name, create); err != nil {
		return nil, err
	} else if file {
		return s.putFileEntity(ctx, kind, name, raw, create, by)
	}
	if !s.base.RuntimeEnabled() {
		return nil, refused(http.StatusForbidden, "runtime_config_disabled", "admin.runtime_config is false: change the config file")
	}
	if !create {
		name = entityName(kind, name)
	}
	name, spec, needsSecret, err := specOf(kind, name, raw)
	if err != nil {
		return nil, err
	}
	if kind == config.KindRole && !create && name == "" {
		return nil, store.ErrNotFound
	}
	if s.base.Source(kind, name) == config.SourceConfig {
		return nil, refused(http.StatusConflict, "configured_entity", kind+" "+name+" is defined in the config file: change it there")
	}
	var secret string
	err = s.changeRuntime(ctx, func(ents []*store.ConfigEntity) (store.ConfigChange, error) {
		var old *store.ConfigEntity
		for _, e := range ents {
			if e.Kind == kind && e.Name == name {
				old = e
			}
		}
		switch {
		case create && old != nil:
			return store.ConfigChange{}, store.ErrConflict
		case !create && old == nil:
			return store.ConfigChange{}, store.ErrNotFound
		}
		e := &store.ConfigEntity{Kind: kind, Name: name, Spec: spec}
		switch {
		case !needsSecret:
		case old != nil && old.SecretHash != "":
			e.SecretHash = old.SecretHash
		default:
			if secret == "" {
				secret = newClientSecret()
			}
			e.SecretHash = config.HashSecret(secret)
		}
		return store.ConfigChange{Kind: kind, Name: name, Put: e, Create: create, By: by}, nil
	})
	if err != nil {
		return nil, err
	}
	what := "updated"
	if create {
		what = "created"
	}
	s.auditEntity(ctx, kind, name, what, by)
	x, err := s.EntityByName(ctx, kind, name)
	if err != nil {
		return nil, err
	}
	return &EntityChange{Entity: x, Secret: secret}, nil
}

// RotateEntitySecret gives a runtime-defined client (or resource's introspection) a new
// secret, returned this once. The old one stops working at once.
func (s *Server) RotateEntitySecret(ctx context.Context, kind, name, by string) (*EntityChange, error) {
	if !kindOK(kind) {
		return nil, store.ErrNotFound
	}
	if file, err := s.toFile(ctx, kind, name, false); err != nil {
		return nil, err
	} else if file {
		return s.rotateFileSecret(ctx, kind, entityName(kind, name), by)
	}
	if !s.base.RuntimeEnabled() {
		return nil, refused(http.StatusForbidden, "runtime_config_disabled", "admin.runtime_config is false: change the config file")
	}
	name = entityName(kind, name)
	if s.base.Source(kind, name) == config.SourceConfig {
		return nil, refused(http.StatusConflict, "configured_entity", kind+" "+name+" is defined in the config file: change it there")
	}
	secret := newClientSecret()
	err := s.changeRuntime(ctx, func(ents []*store.ConfigEntity) (store.ConfigChange, error) {
		for _, e := range ents {
			if e.Kind == kind && e.Name == name {
				if e.SecretHash == "" {
					return store.ConfigChange{}, refused(http.StatusConflict, "no_secret", kind+" "+name+" has no secret")
				}
				n := *e
				n.SecretHash = config.HashSecret(secret)
				return store.ConfigChange{Kind: kind, Name: name, Put: &n, By: by}, nil
			}
		}
		return store.ConfigChange{}, store.ErrNotFound
	})
	if err != nil {
		return nil, err
	}
	s.auditEntity(ctx, kind, name, "secret_rotated", by)
	x, err := s.EntityByName(ctx, kind, name)
	if err != nil {
		return nil, err
	}
	return &EntityChange{Entity: x, Secret: secret}, nil
}

// DeleteEntity removes a runtime-defined entity, unless another one depends on it.
func (s *Server) DeleteEntity(ctx context.Context, kind, name, by string) error {
	if !kindOK(kind) {
		return store.ErrNotFound
	}
	if file, err := s.toFile(ctx, kind, name, false); err != nil {
		return err
	} else if file {
		return s.deleteFileEntity(ctx, kind, entityName(kind, name), by)
	}
	if !s.base.RuntimeEnabled() {
		return refused(http.StatusForbidden, "runtime_config_disabled", "admin.runtime_config is false: change the config file")
	}
	name = entityName(kind, name)
	if s.base.Source(kind, name) == config.SourceConfig {
		return refused(http.StatusConflict, "configured_entity", kind+" "+name+" is defined in the config file: change it there")
	}
	err := s.changeRuntime(ctx, func(ents []*store.ConfigEntity) (store.ConfigChange, error) {
		for _, e := range ents {
			if e.Kind == kind && e.Name == name {
				return store.ConfigChange{Kind: kind, Name: name, By: by}, nil
			}
		}
		return store.ConfigChange{}, store.ErrNotFound
	})
	if err != nil {
		return err
	}
	s.auditEntity(ctx, kind, name, "deleted", by)
	return nil
}

func (s *Server) auditEntity(ctx context.Context, kind, name, what, by string) {
	e := store.AuditEvent{Event: entityEvent(kind, what), Detail: map[string]any{"by": by, kind: name}}
	switch kind {
	case config.KindClient:
		e.ClientID = name
	case config.KindResource:
		e.Resource = name
	}
	s.auditCtx(ctx, e)
}

func problemKey(p *config.RuntimeError) string { return p.Kind + "\x00" + p.Name }

// changeRuntime makes a change against the database's current runtime configuration:
// change sees the entities and says what to do. The change is refused if it makes an
// entity not fit (the changed one, or another that fit before: one depending on it).
// A change that meets another instance's change is tried again.
func (s *Server) changeRuntime(ctx context.Context, change func([]*store.ConfigEntity) (store.ConfigChange, error)) error {
	for attempt := 0; ; attempt++ {
		version, ents, err := s.store.ConfigState(ctx)
		if err != nil {
			return err
		}
		c, err := change(ents)
		if err != nil {
			return err
		}
		_, before := s.build(ents)
		after := slices.DeleteFunc(slices.Clone(ents), func(e *store.ConfigEntity) bool { return e.Kind == c.Kind && e.Name == c.Name })
		if c.Put != nil {
			p := *c.Put
			p.Kind, p.Name = c.Kind, c.Name
			after = append(after, &p)
		}
		_, problems := s.build(after)
		had := map[string]bool{}
		for _, p := range before {
			had[problemKey(p)] = true
		}
		for _, p := range problems {
			changed := p.Kind == c.Kind && p.Name == c.Name
			if changed && c.Put != nil || !changed && !had[problemKey(p)] {
				return refused(http.StatusBadRequest, "invalid_definition", strings.TrimSpace(p.Error()))
			}
		}
		if _, err := s.store.ChangeConfig(ctx, version, c); errors.Is(err, store.ErrStale) && attempt < 5 {
			continue
		} else if err != nil {
			return err
		}
		break
	}
	if err := s.reloadRuntime(ctx, true); err != nil {
		s.dbWarn("runtime configuration not reloaded", err)
	}
	s.announceConfig(ctx)
	return nil
}

// newClientSecret makes a client secret (as `gatehouse secret` does).
func newClientSecret() string { return store.NewSecret() }
