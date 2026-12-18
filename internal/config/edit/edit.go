// Package edit changes a Gatehouse config file in place: the admin console, the admin API
// and the CLI edit the YAML itself, not a copy kept elsewhere.
//
// It works on the file as written, before ${ENV} references are expanded, so comments, key
// order and references survive an edit. A value that comes from the environment
// (${NAME}) or from a file (a key_file beside it) is never overwritten with plain text;
// a new secret goes into a file of its own under secrets/ (SetSecret). Save checks the
// edited document the way `gatehouse check-config` does before anything is written,
// refuses an edit made against an older version of the file, and replaces the file
// atomically, keeping the previous version as a backup.
package edit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

var (
	// ErrStale: the file changed since it was read. Read it again and redo the edit.
	ErrStale = errors.New("the config file changed since it was read")
	// ErrFromEnvironment: the value is a ${NAME} reference; change the variable instead.
	ErrFromEnvironment = errors.New("the value comes from an environment variable")
	// ErrFromFile: the value is read from a file (key_file); replace it with SetSecret.
	ErrFromFile = errors.New("the value is read from a file")
	// ErrEnvReference: a new value holds "${", which loading would expand.
	ErrEnvReference = errors.New(`a value can't contain "${" (it would be read as an environment variable)`)
	// ErrAlias: the path goes through a YAML alias, which other places share.
	ErrAlias = errors.New("the value is a YAML alias shared with other places; edit it in the file")
	// ErrNotFound: nothing is at the path.
	ErrNotFound = errors.New("nothing is at that path")
)

// Doc is a config file being edited.
type Doc struct {
	path string
	// Hash is the SHA-256 of the file as read (hex): Save refuses to replace a file that
	// no longer has it.
	Hash string
	root *yaml.Node // the document node
	// The file as read, and each node of root as it was then (splice.go).
	raw  []byte
	orig map[*yaml.Node]*yaml.Node
	// secrets are the secret files SetSecret will write: path relative to the config's
	// directory, and value.
	secrets map[string]string
}

// Open reads the config file at path.
func Open(path string) (*Doc, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	d, err := parse(raw)
	if err != nil {
		return nil, err
	}
	d.path = path
	return d, nil
}

func hashOf(raw []byte) string {
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

func parse(raw []byte) (*Doc, error) {
	var root yaml.Node
	if err := yaml.Unmarshal(raw, &root); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if root.Kind == 0 { // an empty file
		root = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	}
	if root.Kind != yaml.DocumentNode || len(root.Content) != 1 || root.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("config: the file is not a YAML mapping")
	}
	d := &Doc{Hash: hashOf(raw), root: &root, secrets: map[string]string{}, raw: raw, orig: map[*yaml.Node]*yaml.Node{}}
	snapshot(&root, d.orig)
	return d, nil
}

// Bytes is the edited document as YAML. What wasn't changed is written as it was read,
// byte for byte; what was is written anew (2-space indents).
func (d *Doc) Bytes() ([]byte, error) {
	full, err := d.encode()
	if err != nil {
		return nil, err
	}
	if b, ok := d.splice(full); ok {
		return b, nil
	}
	return full, nil
}

// encode writes the whole document out anew.
func (d *Doc) encode() ([]byte, error) {
	var b bytes.Buffer
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	if err := enc.Encode(d.root); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// find walks steps from the top. With create, missing mapping keys are added (as
// mappings, or as want at the last step); list entries are never created by a walk.
// It returns the node, and for a mapping value its parent mapping and key index.
func (d *Doc) find(steps []step, create bool) (node, parent *yaml.Node, keyAt int, err error) {
	node, keyAt = d.root.Content[0], -1
	for i, s := range steps {
		if node.Kind == yaml.AliasNode {
			return nil, nil, -1, fmt.Errorf("%s: %w", pathString(steps[:i]), ErrAlias)
		}
		at := pathString(steps[:i+1])
		if !s.list {
			if node.Kind != yaml.MappingNode {
				return nil, nil, -1, fmt.Errorf("%s: %s is not a mapping", at, pathString(steps[:i]))
			}
			k := mapKey(node, s.key)
			if k < 0 {
				if !create {
					return nil, nil, -1, fmt.Errorf("%s: %w", at, ErrNotFound)
				}
				node.Content = append(node.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s.key}, &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"})
				k = len(node.Content) - 2
			}
			parent, keyAt, node = node, k, node.Content[k+1]
			continue
		}
		if node.Kind != yaml.SequenceNode {
			return nil, nil, -1, fmt.Errorf("%s: %s is not a list", at, pathString(steps[:i]))
		}
		j := -1
		if s.field == "" {
			if s.index < len(node.Content) {
				j = s.index
			}
		} else {
			for n, e := range node.Content {
				if e.Kind == yaml.MappingNode {
					if k := mapKey(e, s.field); k >= 0 && e.Content[k+1].Kind == yaml.ScalarNode && e.Content[k+1].Value == s.val {
						j = n
						break
					}
				}
			}
		}
		if j < 0 {
			return nil, nil, -1, fmt.Errorf("%s: %w", at, ErrNotFound)
		}
		parent, keyAt, node = node, j, node.Content[j]
	}
	if node.Kind == yaml.AliasNode {
		return nil, nil, -1, fmt.Errorf("%s: %w", pathString(steps), ErrAlias)
	}
	return node, parent, keyAt, nil
}

func mapKey(m *yaml.Node, key string) int {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return i
		}
	}
	return -1
}

// Get returns the value at path, decoded into out (as yaml.Unmarshal would). The value is
// as written: ${NAME} references are not expanded.
func (d *Doc) Get(path string, out any) error {
	steps, err := parsePath(path)
	if err != nil {
		return err
	}
	n, _, _, err := d.find(steps, false)
	if err != nil {
		return err
	}
	return n.Decode(out)
}

// Has reports whether something is at path.
func (d *Doc) Has(path string) bool {
	steps, err := parsePath(path)
	if err != nil {
		return false
	}
	_, _, _, err = d.find(steps, false)
	return err == nil
}

// Set puts value at path, creating the mappings on the way. value is any Go value YAML can
// encode (a struct with yaml tags, a map, a string...). The value it replaces keeps its
// comments. It refuses to overwrite a ${NAME} reference or a value read from a file, and
// a new value with "${" anywhere in it.
func (d *Doc) Set(path string, value any) error {
	steps, err := parsePath(path)
	if err != nil {
		return err
	}
	var nn yaml.Node
	if err := nn.Encode(value); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if hasEnvRef(&nn) {
		return fmt.Errorf("%s: %w", path, ErrEnvReference)
	}
	return d.put(steps, &nn)
}

// SetYAML is Set with the value written as YAML ("open", "[a, b]", "{x: 1}").
func (d *Doc) SetYAML(path, src string) error {
	steps, err := parsePath(path)
	if err != nil {
		return err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(src), &doc); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if len(doc.Content) != 1 {
		return fmt.Errorf("%s: no value", path)
	}
	if hasEnvRef(doc.Content[0]) {
		return fmt.Errorf("%s: %w", path, ErrEnvReference)
	}
	return d.put(steps, doc.Content[0])
}

func (d *Doc) put(steps []step, nn *yaml.Node) error {
	path := pathString(steps)
	last := steps[len(steps)-1]
	if old, parent, k, err := d.find(steps, false); err == nil {
		if hasEnvRef(old) {
			return fmt.Errorf("%s: %w", path, ErrFromEnvironment)
		}
		if parent.Kind == yaml.MappingNode && mapKey(parent, last.key+"_file") >= 0 {
			return fmt.Errorf("%s: %w (%s_file)", path, ErrFromFile, last.key)
		}
		keepComments(old, nn)
		if parent.Kind == yaml.MappingNode {
			parent.Content[k+1] = nn
		} else {
			parent.Content[k] = nn
		}
		return nil
	} else if !errors.Is(err, ErrNotFound) {
		return err
	}
	if last.list {
		return fmt.Errorf("%s: %w (add list entries with Append)", path, ErrNotFound)
	}
	parent, _, _, err := d.find(steps[:len(steps)-1], true)
	if err != nil {
		return err
	}
	if parent.Kind != yaml.MappingNode {
		if parent.Kind == yaml.ScalarNode && parent.Tag == "!!null" { // "key:" with nothing
			*parent = yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		} else {
			return fmt.Errorf("%s: %s is not a mapping", path, pathString(steps[:len(steps)-1]))
		}
	}
	if mapKey(parent, last.key+"_file") >= 0 {
		return fmt.Errorf("%s: %w (%s_file)", path, ErrFromFile, last.key)
	}
	parent.Content = append(parent.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: last.key}, nn)
	return nil
}

// Append adds value at the end of the list at path, creating the list if needed.
func (d *Doc) Append(path string, value any) error {
	steps, err := parsePath(path)
	if err != nil {
		return err
	}
	var nn yaml.Node
	if err := nn.Encode(value); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if hasEnvRef(&nn) {
		return fmt.Errorf("%s: %w", path, ErrEnvReference)
	}
	list, _, _, err := d.find(steps, false)
	if errors.Is(err, ErrNotFound) {
		if err := d.put(steps, &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}); err != nil {
			return err
		}
		list, _, _, err = d.find(steps, false)
	}
	if err != nil {
		return err
	}
	if list.Kind != yaml.SequenceNode {
		return fmt.Errorf("%s is not a list", path)
	}
	list.Content = append(list.Content, &nn)
	return nil
}

// Delete removes what is at path: a mapping key with its value, or a list entry. Removing
// a key that reads its value from a file (key_file) also removes the key_file; the file
// itself stays.
func (d *Doc) Delete(path string) error {
	steps, err := parsePath(path)
	if err != nil {
		return err
	}
	_, parent, k, err := d.find(steps, false)
	if err != nil {
		return err
	}
	if parent.Kind == yaml.SequenceNode {
		parent.Content = append(parent.Content[:k], parent.Content[k+1:]...)
		return nil
	}
	key := parent.Content[k].Value
	parent.Content = append(parent.Content[:k], parent.Content[k+2:]...)
	if f := mapKey(parent, key+"_file"); f >= 0 {
		parent.Content = append(parent.Content[:f], parent.Content[f+2:]...)
	}
	return nil
}

// hasEnvRef reports a scalar (or anything inside a value) that holds a ${NAME} reference.
func hasEnvRef(n *yaml.Node) bool {
	if n.Kind == yaml.ScalarNode {
		return strings.Contains(n.Value, "${")
	}
	for _, c := range n.Content {
		if hasEnvRef(c) {
			return true
		}
	}
	return false
}

// keepComments moves the comments of the value being replaced onto its replacement.
func keepComments(old, nn *yaml.Node) {
	if nn.HeadComment == "" {
		nn.HeadComment = old.HeadComment
	}
	if nn.LineComment == "" {
		nn.LineComment = old.LineComment
	}
	if nn.FootComment == "" {
		nn.FootComment = old.FootComment
	}
}

// Value parses YAML or JSON into a node to Set or Append, in block style: JSON's braces,
// brackets and quotes become the file's usual layout.
func Value(src []byte) (*yaml.Node, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(src, &doc); err != nil {
		return nil, err
	}
	if len(doc.Content) == 0 {
		return nil, errors.New("empty value")
	}
	var block func(*yaml.Node)
	block = func(n *yaml.Node) {
		n.Style &^= yaml.FlowStyle
		if n.Kind == yaml.ScalarNode {
			// The encoder quotes a string only where it would read as something else.
			n.Style &^= yaml.DoubleQuotedStyle | yaml.SingleQuotedStyle
		}
		for _, c := range n.Content {
			block(c)
		}
	}
	block(doc.Content[0])
	return doc.Content[0], nil
}
