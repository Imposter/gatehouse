package config

import (
	"fmt"
	"regexp"
	"strings"
)

// pathToken is one step of a path as people write it: a key (local, signup), an index or
// a selector in brackets ([0], [client_id=notes], ["app.admin"], [] for any item), or *
// (any of a mapping's keys).
var pathToken = regexp.MustCompile(`^(?:\.?([A-Za-z0-9_-]+)|\.?\[((?:"[^"]*"|[^\]])*)\]|\.?(\*))`)

// FieldAt is the field a path names, and its catalogue key: local.signup, upstreams[0].scopes,
// clients[client_id=notes].name, roles["app.admin"].description, or the catalogue's own
// upstreams.[].scopes and roles.*.emails. An unknown key is an error saying which keys
// are there, with the one most likely meant.
func FieldAt(fields []Field, path string) (Field, string, error) {
	cur := Field{Kind: KindObject, Fields: fields}
	var key []string
	rest := strings.TrimSpace(path)
	if rest == "" {
		return Field{}, "", fmt.Errorf("no path")
	}
	for rest != "" {
		m := pathToken.FindStringSubmatch(rest)
		if m == nil {
			return Field{}, "", fmt.Errorf("%s: can't read the path at %q", path, rest)
		}
		rest = rest[len(m[0]):]
		at := strings.Join(key, ".")
		bracket := strings.HasPrefix(strings.TrimPrefix(m[0], "."), "[")
		switch {
		case m[1] != "" && cur.Kind == KindObject:
			var names []string
			found := false
			for _, f := range cur.Fields {
				names = append(names, f.Name)
				if f.Name == m[1] {
					cur, found = f, true
					break
				}
			}
			if !found {
				where := "the file"
				if at != "" {
					where = at
				}
				msg := fmt.Sprintf("%s has no field %q", where, m[1])
				if s := closest(m[1], names); s != "" {
					msg += fmt.Sprintf(" (did you mean %s?)", s)
				}
				return Field{}, "", fmt.Errorf("%s", msg)
			}
			key = append(key, m[1])
		case (m[1] != "" || m[3] != "" || bracket) && cur.Kind == KindMap:
			cur, key = *cur.Value, append(key, "*")
		case bracket && cur.Kind == KindList:
			cur, key = *cur.Item, append(key, "[]")
		default:
			return Field{}, "", fmt.Errorf("%s: %s isn't a list, a mapping or a section, so %q goes nowhere", path, orFile(at), strings.TrimPrefix(m[0], "."))
		}
	}
	return cur, strings.Join(key, "."), nil
}

func orFile(at string) string {
	if at == "" {
		return "the file"
	}
	return at
}
