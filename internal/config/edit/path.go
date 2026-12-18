package edit

import (
	"fmt"
	"strconv"
	"strings"
)

// A path names a place in the config document, from the top:
//
//	local.signup                     a key in a mapping
//	clients[client_id=notes].name    the list entry whose client_id is notes
//	realms[id=acme].local.signup     (the same, for realms)
//	resources[url=https://x/mcp]     the selector's value runs to the closing bracket
//	upstreams[0].scopes              a list entry by position
//	roles["app.admin"]               a mapping key with dots or brackets in it
type step struct {
	list       bool   // a list step; otherwise a mapping key
	key        string // the mapping key
	index      int    // the list position, when field is ""
	field, val string // the list entry whose field has this value
}

// pathString writes steps back as a path (for messages).
func pathString(steps []step) string {
	var b strings.Builder
	for i, s := range steps {
		switch {
		case s.list && s.field != "":
			b.WriteString("[" + s.field + "=" + s.val + "]")
		case s.list:
			b.WriteString("[" + strconv.Itoa(s.index) + "]")
		case s.key == "" || strings.ContainsAny(s.key, ".[]\"="):
			b.WriteString("[" + strconv.Quote(s.key) + "]")
		default:
			if i > 0 {
				b.WriteByte('.')
			}
			b.WriteString(s.key)
		}
	}
	return b.String()
}

func parsePath(p string) ([]step, error) {
	bad := func(why string) ([]step, error) { return nil, fmt.Errorf("path %q: %s", p, why) }
	if p == "" {
		return bad("empty")
	}
	var steps []step
	for i := 0; i < len(p); {
		switch p[i] {
		case '.':
			if i == 0 || i == len(p)-1 || p[i+1] == '.' || p[i+1] == '[' {
				return bad("misplaced '.'")
			}
			i++
		case '[':
			end := strings.IndexByte(p[i:], ']')
			if i+1 < len(p) && p[i+1] == '"' { // a quoted key: find the closing quote first
				q, err := strconv.QuotedPrefix(p[i+1:])
				if err != nil || i+1+len(q) >= len(p) || p[i+1+len(q)] != ']' {
					return bad("unclosed quoted key")
				}
				key, _ := strconv.Unquote(q)
				steps = append(steps, step{key: key})
				i += len(q) + 2
				continue
			}
			if end < 0 {
				return bad("unclosed '['")
			}
			inner := p[i+1 : i+end]
			i += end + 1
			if f, v, ok := strings.Cut(inner, "="); ok {
				if f == "" || v == "" {
					return bad("a selector is [field=value]")
				}
				steps = append(steps, step{list: true, field: f, val: v})
				continue
			}
			n, err := strconv.Atoi(inner)
			if err != nil || n < 0 {
				return bad("a list step is [position] or [field=value]")
			}
			steps = append(steps, step{list: true, index: n})
		default:
			j := i
			for j < len(p) && p[j] != '.' && p[j] != '[' {
				j++
			}
			steps = append(steps, step{key: p[i:j]})
			i = j
		}
	}
	return steps, nil
}
