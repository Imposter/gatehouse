package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"

	"gopkg.in/yaml.v3"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/config/edit"
	"github.com/Imposter/gatehouse/internal/server"
	"github.com/Imposter/gatehouse/internal/store"
)

// adopt moves the clients, resources and roles kept in the database into the config file,
// every realm's into its own place, and then takes them out of the database. The file is
// saved only if it still loads; an entity the file already has is refused. With every one
// moved, admin.runtime_config is set to false (if it isn't set), so the file is the only
// place they are kept. dryRun prints the file as it would be, and changes nothing.
func adopt(path string, dryRun bool, out, msgs io.Writer) error {
	ctx := context.Background()
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	root, err := openStore(cfg)
	if err != nil {
		return err
	}
	defer root.Close()
	d, err := edit.Open(path)
	if err != nil {
		return err
	}
	type moved struct {
		st   *store.Store
		kind string
		name string
	}
	var all []moved
	for _, rc := range cfg.Realms() {
		st := root.Realm(rc.RealmID())
		_, ents, err := st.ConfigState(ctx)
		if err != nil {
			return err
		}
		prefix := server.RealmPrefix(d, rc.RealmID())
		for _, e := range ents {
			at, err := server.FileEntity(d, prefix, e.Kind, e.Name)
			if err != nil {
				return err
			}
			if at != "" {
				return fmt.Errorf("realm %s: %s %s is in the config file and the database: remove one, then adopt again", rc.RealmID(), e.Kind, e.Name)
			}
			node, err := edit.Value([]byte(e.Spec))
			if err != nil || node.Kind != yaml.MappingNode {
				return fmt.Errorf("realm %s: %s %s: its definition in the database isn't an object", rc.RealmID(), e.Kind, e.Name)
			}
			if e.SecretHash != "" {
				holder := node
				if e.Kind == config.KindResource {
					holder = mapChild(node, "introspection")
				}
				if holder == nil {
					return fmt.Errorf("realm %s: %s %s has a secret but no introspection", rc.RealmID(), e.Kind, e.Name)
				}
				holder.Content = append(holder.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "secret_hash"},
					&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: e.SecretHash})
			}
			if e.Kind == config.KindRole {
				err = d.Set(prefix+server.EntityList(e.Kind)+"["+strconv.Quote(e.Name)+"]", node)
			} else {
				err = d.Append(prefix+server.EntityList(e.Kind), node)
			}
			if err != nil {
				return fmt.Errorf("realm %s: %s %s: %w", rc.RealmID(), e.Kind, e.Name, err)
			}
			all = append(all, moved{st, e.Kind, e.Name})
			fmt.Fprintf(msgs, "realm %s: %s %s\n", rc.RealmID(), e.Kind, e.Name)
		}
	}
	hadSetting := d.Has("admin.runtime_config")
	if len(all) == 0 && hadSetting {
		fmt.Fprintln(msgs, "nothing to adopt: the database has no clients, resources or roles")
		return nil
	}
	if !hadSetting {
		if err := d.Set("admin.runtime_config", false); err != nil {
			return err
		}
	}
	if dryRun {
		b, err := d.Bytes()
		if err != nil {
			return err
		}
		_, err = out.Write(b)
		return err
	}
	if err := d.Save(edit.Options{}); err != nil {
		var inv *edit.InvalidError
		if errors.As(err, &inv) {
			return fmt.Errorf("the database's entities don't fit the config file, so nothing was changed: %w", inv.Err)
		}
		return err
	}
	for _, m := range all {
		for attempt := 0; ; attempt++ {
			v, _, err := m.st.ConfigState(ctx)
			if err != nil {
				return err
			}
			_, err = m.st.ChangeConfig(ctx, v, store.ConfigChange{Kind: m.kind, Name: m.name, By: "gatehouse config adopt"})
			if errors.Is(err, store.ErrStale) && attempt < 5 {
				continue
			}
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return fmt.Errorf("saved in the config file, but not removed from the database: %s %s: %w", m.kind, m.name, err)
			}
			break
		}
	}
	fmt.Fprintf(msgs, "moved %d into %s\n", len(all), path)
	if hadSetting {
		fmt.Fprintln(msgs, "admin.runtime_config is set in the file, and left as it is")
	} else {
		fmt.Fprintln(msgs, "admin.runtime_config is now false: the file is the only place clients, resources and roles are kept")
	}
	return nil
}

func mapChild(m *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}
