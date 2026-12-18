package edit

import (
	"errors"
	"fmt"
	"reflect"
	"strings"

	"gopkg.in/yaml.v3"
)

// Merge makes the value at path what src says (YAML; empty or null removes it), changing
// only the parts that differ, so the comments, layout and ${ENV} references of the rest
// stay as they are. A ${...} in src is accepted only where the value at path already has
// it word for word (it is the file's own, shown back). A YAML alias in the file is
// accepted where src leaves it as it is; changing it is refused (ErrAlias).
func (d *Doc) Merge(path, src string) error {
	steps, err := parsePath(path)
	if err != nil {
		return err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(src), &doc); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	var nn *yaml.Node
	if len(doc.Content) > 0 && !(doc.Content[0].Kind == yaml.ScalarNode && doc.Content[0].Tag == "!!null") {
		nn = doc.Content[0]
	}
	old, _, _, err := d.find(steps, false)
	switch {
	case errors.Is(err, ErrNotFound) || err != nil && errors.Is(err, ErrAlias) && nn == nil:
		old = nil
	case err != nil:
		return err
	}
	if nn == nil {
		if old == nil {
			return nil
		}
		return d.Delete(path)
	}
	refs := map[string]bool{}
	if old != nil {
		envRefs(old, refs)
	}
	if bad := newRef(nn, refs); bad != "" {
		return fmt.Errorf("%s: %q: %w", path, bad, ErrEnvReference)
	}
	if old == nil {
		return d.put(steps, nn)
	}
	merged, err := mergeNode(path, old, nn)
	if err != nil {
		return err
	}
	if merged != old {
		_, parent, k, _ := d.find(steps, false)
		if parent == nil { // the document itself
			d.root.Content[0] = merged
		} else if parent.Kind == yaml.MappingNode {
			parent.Content[k+1] = merged
		} else {
			parent.Content[k] = merged
		}
	}
	return nil
}

// mergeNode updates old to be nn, in place where both are mappings, and returns the node to
// keep: old itself, or nn in its place.
func mergeNode(path string, old, nn *yaml.Node) (*yaml.Node, error) {
	if sameValue(old, nn) {
		return old, nil
	}
	// An anchor's value is shared with its aliases, and an alias is the anchor's: changing
	// either changes other places too.
	if old.Kind == yaml.AliasNode || old.Anchor != "" || hasAlias(old) && old.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("%s: %w", path, ErrAlias)
	}
	if old.Kind != yaml.MappingNode || nn.Kind != yaml.MappingNode {
		keepComments(old, nn)
		return nn, nil
	}
	// Both mappings: key by key, in the file's order, new keys after.
	var out []*yaml.Node
	for i := 0; i+1 < len(old.Content); i += 2 {
		k, v := old.Content[i], old.Content[i+1]
		j := mapKey(nn, k.Value)
		if j < 0 {
			if v.Kind == yaml.AliasNode || hasAlias(v) {
				return nil, fmt.Errorf("%s.%s: %w", path, k.Value, ErrAlias)
			}
			continue // removed
		}
		m, err := mergeNode(path+"."+k.Value, v, nn.Content[j+1])
		if err != nil {
			return nil, err
		}
		out = append(out, k, m)
	}
	for i := 0; i+1 < len(nn.Content); i += 2 {
		if mapKey(old, nn.Content[i].Value) < 0 {
			out = append(out, nn.Content[i], nn.Content[i+1])
		}
	}
	old.Content = out
	return old, nil
}

// sameValue reports whether two nodes hold the same data (aliases resolved), however
// they are written.
func sameValue(a, b *yaml.Node) bool {
	var x, y any
	if a.Decode(&x) != nil || b.Decode(&y) != nil {
		return false
	}
	return reflect.DeepEqual(x, y)
}

func hasAlias(n *yaml.Node) bool {
	if n.Kind == yaml.AliasNode || n.Anchor != "" {
		return true
	}
	for _, c := range n.Content {
		if hasAlias(c) {
			return true
		}
	}
	return false
}

// envRefs collects the scalars with ${...} in them.
func envRefs(n *yaml.Node, into map[string]bool) {
	if n.Kind == yaml.ScalarNode && strings.Contains(n.Value, "${") {
		into[n.Value] = true
	}
	for _, c := range n.Content {
		envRefs(c, into)
	}
}

// newRef is a scalar of n with a ${...} that isn't one of allowed ("" if none).
func newRef(n *yaml.Node, allowed map[string]bool) string {
	if n.Kind == yaml.ScalarNode && strings.Contains(n.Value, "${") && !allowed[n.Value] {
		return n.Value
	}
	for _, c := range n.Content {
		if s := newRef(c, allowed); s != "" {
			return s
		}
	}
	return ""
}
