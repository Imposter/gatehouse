package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"gopkg.in/yaml.v3"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/config/edit"
	"github.com/Imposter/gatehouse/internal/store"
)

// Clients, resources and roles kept in the config file, changed through the admin API and
// the CLI: the change is written to the file (config/edit: comments and ${ENV} references
// stay), which must still load, and then applied (Options.Reload).
//
// Where the server can write its config file, that's where new entities go, unless
// admin.runtime_config is true. Entities already in the database stay there, and are
// changed there, until `gatehouse config adopt` moves them into the file.

// fileWrites reports whether changes go to the config file.
func (s *Server) fileWrites() bool { return s.configFile != "" && !s.base.RuntimeChosen() }

// toFile reports whether a change to an entity goes to the config file: every change
// there, but one to an entity the database has.
func (s *Server) toFile(ctx context.Context, kind, name string, create bool) (bool, error) {
	if !s.fileWrites() {
		return false, nil
	}
	if create {
		return true, nil
	}
	in, err := s.inDatabase(ctx, kind, entityName(kind, name))
	return !in, err
}

// inDatabase reports whether the database defines the entity (whether or not it fits).
func (s *Server) inDatabase(ctx context.Context, kind, name string) (bool, error) {
	if !s.base.RuntimeEnabled() {
		return false, nil
	}
	_, ents, err := s.store.ConfigState(ctx)
	if err != nil {
		return false, err
	}
	for _, e := range ents {
		if e.Kind == kind && e.Name == name {
			return true, nil
		}
	}
	return false, nil
}

// RealmPrefix is where a realm's settings are in the config file: the top level, or its
// entry in realms.
func RealmPrefix(d *edit.Doc, realm string) string {
	if d.Has("realms") {
		return "realms[id=" + realm + "]."
	}
	return ""
}

// EntityList is the list (or, for roles, the mapping) a kind's entities are in.
func EntityList(kind string) string {
	switch kind {
	case config.KindClient:
		return "clients"
	case config.KindResource:
		return "resources"
	}
	return "roles"
}

// FileEntity finds an entity in the file, and returns its path ("" if it isn't there).
func FileEntity(d *edit.Doc, prefix, kind, name string) (string, error) {
	list := prefix + EntityList(kind)
	if kind == config.KindRole {
		p := list + "[" + strconv.Quote(name) + "]"
		if d.Has(p) {
			return p, nil
		}
		return "", nil
	}
	var entries []struct {
		ID  string `yaml:"client_id"`
		URL string `yaml:"url"`
	}
	if err := d.Get(list, &entries); err != nil && !errors.Is(err, edit.ErrNotFound) {
		return "", err
	}
	for i, e := range entries {
		if kind == config.KindClient && e.ID == name || kind == config.KindResource && e.URL != "" && entityName(kind, e.URL) == name {
			return fmt.Sprintf("%s[%d]", list, i), nil
		}
	}
	return "", nil
}

// setKey sets a mapping node's key to a string, adding it if it isn't there.
func setKey(m *yaml.Node, key, value string) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content[i+1] = &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value}
			return
		}
	}
	m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value})
}

// child is a mapping node's value for key (nil if it hasn't one).
func child(m *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

// secretPath is where an entity's secret is, under its path: a client's own, a resource's
// introspection credentials'.
func secretPath(kind string) string {
	if kind == config.KindResource {
		return "introspection."
	}
	return ""
}

// editFile opens the config file, lets change edit it, and saves it; a file that changed
// meanwhile is read again and the change made again. An edit the file can't take, or that
// leaves it not loading, is refused.
func (s *Server) editFile(change func(*edit.Doc, string) error) error {
	for attempt := 0; ; attempt++ {
		d, err := edit.Open(s.configFile)
		if err != nil {
			return err
		}
		if err := change(d, RealmPrefix(d, s.Realm())); err != nil {
			return err
		}
		err = d.Save(edit.Options{})
		if errors.Is(err, edit.ErrStale) && attempt < 3 {
			continue
		}
		if err != nil {
			var pe *edit.InvalidError
			if errors.As(err, &pe) {
				return refused(http.StatusBadRequest, "invalid_definition", pe.Err.Error())
			}
			return err
		}
		break
	}
	if s.reloadConfig != nil {
		if err := s.reloadConfig(); err != nil {
			return refused(http.StatusInternalServerError, "not_applied", "saved in the config file, but not applied: "+err.Error())
		}
	}
	return nil
}

// fileRefusal turns what config/edit refuses into an answer for the API.
func fileRefusal(err error) error {
	for _, e := range []error{edit.ErrFromEnvironment, edit.ErrFromFile, edit.ErrAlias, edit.ErrEnvReference} {
		if errors.Is(err, e) {
			return refused(http.StatusConflict, "config_file", err.Error()+": change it in the config file")
		}
	}
	return err
}

// putFileEntity creates or replaces an entity in the config file (see PutEntity).
func (s *Server) putFileEntity(ctx context.Context, kind, name string, raw []byte, create bool, by string) (*EntityChange, error) {
	name, spec, needsSecret, err := specOf(kind, name, raw)
	if err != nil {
		return nil, err
	}
	if kind == config.KindRole && !create && name == "" {
		return nil, store.ErrNotFound
	}
	if create {
		if in, err := s.inDatabase(ctx, kind, name); err != nil {
			return nil, err
		} else if in {
			return nil, store.ErrConflict
		}
	}
	// The theme a client or resource names must be one the server has.
	rt := config.Runtime{}
	switch kind {
	case config.KindClient:
		var c config.Client
		json.Unmarshal([]byte(spec), &c)
		rt.Clients = []*config.Client{&c}
	case config.KindResource:
		var r config.Resource
		json.Unmarshal([]byte(spec), &r)
		rt.Resources = []*config.Resource{&r}
	}
	if bad := s.themeProblems(&rt); len(bad) > 0 {
		return nil, refused(http.StatusBadRequest, "invalid_definition", bad[0].Err.Error())
	}
	// The file gets the definition as written (only the keys it has), named.
	node, err := edit.Value(raw)
	if err != nil || node.Kind != yaml.MappingNode {
		return nil, refused(http.StatusBadRequest, "invalid_definition", "a definition is a JSON object")
	}
	switch kind {
	case config.KindClient:
		setKey(node, "client_id", name)
	case config.KindResource:
		setKey(node, "url", name)
	}
	var secret string
	hasSecret := false
	err = s.editFile(func(d *edit.Doc, prefix string) error {
		hasSecret = false
		at, err := FileEntity(d, prefix, kind, name)
		if err != nil {
			return err
		}
		switch {
		case create && at != "":
			return store.ErrConflict
		case !create && at == "":
			return store.ErrNotFound
		}
		// A client that names no authentication method uses its secret if it has one
		// (client_secret_basic), so it keeps it.
		keepSecret := needsSecret
		if kind == config.KindClient && at != "" && !keepSecret {
			var c config.Client
			json.Unmarshal([]byte(spec), &c)
			keepSecret = c.TokenEndpointAuthMethod == ""
		}
		if keepSecret {
			// An entity that has a secret keeps it; a new one that needs one gets one.
			holder := node
			if kind == config.KindResource {
				holder = child(node, "introspection")
			}
			var hash, file string
			if at != "" {
				d.Get(at+"."+secretPath(kind)+"secret_hash", &hash)
				d.Get(at+"."+secretPath(kind)+"secret_file", &file)
			}
			switch {
			case file != "":
				setKey(holder, "secret_file", file)
				hasSecret = true
			case hash != "":
				setKey(holder, "secret_hash", hash)
				hasSecret = true
			case needsSecret:
				hasSecret = true
				if secret == "" {
					secret = newClientSecret()
				}
				setKey(holder, "secret_hash", config.HashSecret(secret))
			}
		}
		switch {
		case kind == config.KindRole && at == "":
			err = d.Set(prefix+"roles["+strconv.Quote(name)+"]", node)
		case at == "":
			err = d.Append(prefix+EntityList(kind), node)
		default:
			// The definition comes from what the server loaded, so ${NAME} references are
			// expanded in it: where a value is still what its reference gives, the
			// reference stays (and so does the rest of the file's text it leaves alone).
			err = d.MergeValue(at, node, config.ExpandEnv)
		}
		return fileRefusal(err)
	})
	if err != nil {
		return nil, err
	}
	what := "updated"
	if create {
		what = "created"
	}
	s.auditEntity(ctx, kind, name, what, by)
	return &EntityChange{Entity: &Entity{Kind: kind, Name: name, Source: config.SourceConfig, Spec: json.RawMessage(spec), HasSecret: hasSecret}, Secret: secret}, nil
}

// rotateFileSecret gives an entity in the config file a new secret (see RotateEntitySecret).
func (s *Server) rotateFileSecret(ctx context.Context, kind, name, by string) (*EntityChange, error) {
	if kind == config.KindRole {
		return nil, refused(http.StatusConflict, "no_secret", kind+" "+name+" has no secret")
	}
	secret := newClientSecret()
	err := s.editFile(func(d *edit.Doc, prefix string) error {
		at, err := FileEntity(d, prefix, kind, name)
		if err != nil {
			return err
		}
		if at == "" {
			return store.ErrNotFound
		}
		base := at + "." + secretPath(kind)
		if !d.Has(base+"secret_hash") && !d.Has(base+"secret_file") {
			return refused(http.StatusConflict, "no_secret", kind+" "+name+" has no secret")
		}
		if d.Has(base + "secret_file") {
			// The hash replaces the file (the old secret stops working); the file itself is
			// left for whoever put it there.
			if err := d.Delete(base + "secret_file"); err != nil {
				return err
			}
		}
		return fileRefusal(d.Set(base+"secret_hash", config.HashSecret(secret)))
	})
	if err != nil {
		return nil, err
	}
	s.auditEntity(ctx, kind, name, "secret_rotated", by)
	x, err := s.EntityByName(ctx, kind, name)
	if err != nil {
		x = &Entity{Kind: kind, Name: name, Source: config.SourceConfig, HasSecret: true}
	}
	return &EntityChange{Entity: x, Secret: secret}, nil
}

// deleteFileEntity removes an entity from the config file (see DeleteEntity). One that
// another depends on is refused: the file wouldn't load.
func (s *Server) deleteFileEntity(ctx context.Context, kind, name, by string) error {
	err := s.editFile(func(d *edit.Doc, prefix string) error {
		at, err := FileEntity(d, prefix, kind, name)
		if err != nil {
			return err
		}
		if at == "" {
			return store.ErrNotFound
		}
		return fileRefusal(d.Delete(at))
	})
	if err != nil {
		return err
	}
	s.auditEntity(ctx, kind, name, "deleted", by)
	return nil
}
