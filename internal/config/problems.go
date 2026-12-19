package config

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Problems say why a config file doesn't load, field by field, so a form can show each
// under the field it is about, in the reader's language. The loader's error stays the
// authority: Explain describes the errors the loader finds, and adds none of its own.

// Problem codes. A console words each code itself; Message is the English sentence.
const (
	// ProblemUnknownField: a key the field has no field for. Suggestion is the closest key.
	ProblemUnknownField = "unknown_field"
	// ProblemWrongType: a value of the wrong kind. Want is the kind the field takes.
	ProblemWrongType = "wrong_type"
	// ProblemNotOption: a value not among the field's options.
	ProblemNotOption = "not_option"
	// ProblemTooSmall and ProblemTooLarge: a number or duration past Limit.
	ProblemTooSmall = "too_small"
	ProblemTooLarge = "too_large"
	// ProblemInvalid: anything else; Message says what.
	ProblemInvalid = "invalid"
)

// Step is one step of a path in the file: a key, or a list's index.
type Step struct {
	Key   string
	Index int
	// IsIndex: the step is Index, into a list.
	IsIndex bool
}

// MarshalJSON writes a key as a string and an index as a number.
func (s Step) MarshalJSON() ([]byte, error) {
	if s.IsIndex {
		return json.Marshal(s.Index)
	}
	return json.Marshal(s.Key)
}

// UnmarshalJSON reads a string as a key and a number as an index.
func (s *Step) UnmarshalJSON(b []byte) error {
	if len(b) > 0 && b[0] == '"' {
		*s = Step{}
		return json.Unmarshal(b, &s.Key)
	}
	*s = Step{IsIndex: true}
	return json.Unmarshal(b, &s.Index)
}

// Problem is one reason a config file doesn't load.
type Problem struct {
	// Realm is the realms entry the problem is in ("" for the top level).
	Realm string `json:"realm,omitempty"`
	// Path is where the problem is, from the top of the file or of the realm's entry
	// (empty when it is about the whole file).
	Path []Step `json:"path"`
	// Field is the path in the catalogue's form (lists' indexes as "[]").
	Field string `json:"field,omitempty"`
	Line  int    `json:"line,omitempty"`
	Code  string `json:"code"`
	// Message is the problem in English, as the loader or the CLI says it.
	Message string `json:"message"`
	// Suggestion, for unknown_field: the field's closest key, if one is close.
	Suggestion string `json:"suggestion,omitempty"`
	// Want, for wrong_type: the kind of value the field takes.
	Want string `json:"want,omitempty"`
	// Limit, for too_small and too_large: the minimum or maximum.
	Limit string `json:"limit,omitempty"`
}

// Explain says why raw doesn't load, field by field (nil when it loads).
func Explain(raw []byte, baseDir string) []Problem {
	_, err := Parse(raw, baseDir)
	if err == nil {
		return nil
	}
	return ExplainError(raw, err)
}

// ExplainError describes err, the loader's error for raw.
func ExplainError(raw []byte, err error) []Problem {
	expanded, missing := expandEnv(string(raw))
	if len(missing) > 0 {
		return []Problem{{Path: []Step{}, Code: ProblemInvalid, Message: strings.TrimPrefix(err.Error(), "config: ")}}
	}
	var doc yaml.Node
	if yaml.Unmarshal([]byte(expanded), &doc) != nil || len(doc.Content) != 1 || resolve(doc.Content[0]).Kind != yaml.MappingNode {
		msg := strings.TrimPrefix(err.Error(), "config: ")
		return []Problem{{Path: []Step{}, Code: ProblemInvalid, Message: msg, Line: errLine(msg)}}
	}
	root := resolve(doc.Content[0])
	schema := Schema(nil)
	var out []Problem
	// The shape of every entry: unknown keys and values of the wrong kind, which the
	// loader always refuses (it reports only the first).
	for i := 0; i+1 < len(root.Content); i += 2 {
		k, v := root.Content[i], resolve(root.Content[i+1])
		if k.Value == "realms" && v.Kind == yaml.SequenceNode {
			for _, e := range v.Content {
				e = resolve(e)
				if e.Kind != yaml.MappingNode {
					continue
				}
				realm := ""
				own := &yaml.Node{Kind: yaml.MappingNode}
				for j := 0; j+1 < len(e.Content); j += 2 {
					if e.Content[j].Value == "id" {
						realm = e.Content[j+1].Value
						continue
					}
					own.Content = append(own.Content, e.Content[j], e.Content[j+1])
				}
				shapeProblems(own, schema, "", nil, realm, &out)
			}
			continue
		}
		shapeProblems(&yaml.Node{Kind: yaml.MappingNode, Content: []*yaml.Node{k, root.Content[i+1]}}, schema, "", nil, "", &out)
	}
	// The loader's own error, placed at its field when it names one.
	// When the shape is wrong, that is what the loader refused (it decodes before anything
	// else), so its own report of the first such problem would only say it again.
	p := placeError(err.Error(), root, schema)
	if len(p.Path) == 0 && len(out) > 0 {
		return out
	}
	if !slices.ContainsFunc(out, func(q Problem) bool { return q.Realm == p.Realm && samePath(q.Path, p.Path) }) {
		out = append(out, p)
	}
	return out
}

func samePath(a, b []Step) bool { return slices.Equal(a, b) }

// PathText is a path as a person reads it: upstreams[0].client_id.
func PathText(path []Step) string {
	var b strings.Builder
	for _, s := range path {
		switch {
		case s.IsIndex:
			fmt.Fprintf(&b, "[%d]", s.Index)
		case b.Len() > 0:
			b.WriteString("." + s.Key)
		default:
			b.WriteString(s.Key)
		}
	}
	return b.String()
}

// expandEnv replaces ${NAME} references as Parse does, and lists the unset ones.
func expandEnv(s string) (string, []string) {
	var missing []string
	out := envRef.ReplaceAllStringFunc(s, func(m string) string {
		name := envRef.FindStringSubmatch(m)[1]
		v, ok := os.LookupEnv(name)
		if !ok {
			missing = append(missing, name)
		}
		return v
	})
	return out, missing
}

// shapeProblems checks a mapping's keys and values against fields.
func shapeProblems(n *yaml.Node, fields []Field, field string, path []Step, realm string, out *[]Problem) {
	n = resolve(n)
	if n.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		fp := k.Value
		if field != "" {
			fp = field + "." + k.Value
		}
		p := append(slices.Clone(path), Step{Key: k.Value})
		j := slices.IndexFunc(fields, func(f Field) bool { return f.Name == k.Value })
		if j < 0 {
			var names []string
			for _, f := range fields {
				names = append(names, f.Name)
			}
			where := "the top level"
			if len(path) > 0 {
				where = PathText(path)
			}
			pr := Problem{Realm: realm, Path: p, Field: fp, Line: k.Line, Code: ProblemUnknownField,
				Message: fmt.Sprintf("%s has no field %q", where, k.Value), Suggestion: closest(k.Value, names)}
			if pr.Suggestion != "" {
				pr.Message += fmt.Sprintf(" (did you mean %s?)", pr.Suggestion)
			}
			*out = append(*out, pr)
			continue
		}
		valueProblems(v, fields[j], fp, p, realm, out)
	}
}

// valueProblems checks a value against its field.
func valueProblems(v *yaml.Node, f Field, field string, path []Step, realm string, out *[]Problem) {
	v = resolve(v)
	if v.Kind == yaml.ScalarNode && v.Tag == "!!null" {
		return // left empty: the same as left out
	}
	wrong := func(want string) {
		*out = append(*out, Problem{Realm: realm, Path: path, Field: field, Line: v.Line, Code: ProblemWrongType,
			Message: fmt.Sprintf("%s: %s", PathText(path), wantText[want]), Want: want})
	}
	switch f.Kind {
	case KindObject:
		if v.Kind != yaml.MappingNode {
			wrong(KindObject)
			return
		}
		shapeProblems(v, f.Fields, field, path, realm, out)
	case KindMap:
		if v.Kind != yaml.MappingNode {
			wrong(KindMap)
			return
		}
		for i := 0; i+1 < len(v.Content); i += 2 {
			valueProblems(v.Content[i+1], *f.Value, field+".*", append(slices.Clone(path), Step{Key: v.Content[i].Value}), realm, out)
		}
	case KindList:
		if v.Kind != yaml.SequenceNode {
			wrong(KindList)
			return
		}
		for i, item := range v.Content {
			valueProblems(item, *f.Item, field+".[]", append(slices.Clone(path), Step{Index: i, IsIndex: true}), realm, out)
		}
	case KindString, KindInt, KindFloat, KindBool, KindDuration:
		if v.Kind != yaml.ScalarNode {
			wrong(f.Kind)
			return
		}
		if !scalarFits(f.Kind, v) {
			wrong(f.Kind)
		}
	}
}

var wantText = map[string]string{
	KindObject:   "should be a set of fields",
	KindMap:      "should be a mapping of names to values",
	KindList:     "should be a list",
	KindString:   "should be text",
	KindInt:      "should be a whole number",
	KindFloat:    "should be a number",
	KindBool:     "should be true or false",
	KindDuration: `should be a duration, such as 30s, 15m or 2h`,
}

// scalarFits says whether a scalar decodes as a field of kind does.
func scalarFits(kind string, v *yaml.Node) bool {
	switch kind {
	case KindInt:
		var n int64
		return v.Decode(&n) == nil
	case KindFloat:
		var n float64
		return v.Decode(&n) == nil
	case KindBool:
		var b bool
		return v.Decode(&b) == nil
	case KindDuration:
		var d Duration
		return v.Decode(&d) == nil
	case KindString:
		var s string
		return v.Decode(&s) == nil
	}
	return true
}

// closest is the name nearest to s, if one is close enough to be a slip.
func closest(s string, names []string) string {
	best, bestD := "", 3
	for _, n := range names {
		d := editDistance(strings.ToLower(s), n)
		if d < bestD || (d == bestD && best != "" && n < best) {
			best, bestD = n, d
		}
	}
	if best != "" && bestD > len(s)/3 && bestD > 1 {
		return ""
	}
	return best
}

func editDistance(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	prev := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		cur := make([]int, len(rb)+1)
		cur[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev = cur
	}
	return prev[len(rb)]
}

var (
	lineRe     = regexp.MustCompile(`\bline (\d+)\b`)
	realmErrRe = regexp.MustCompile(`^realm ([A-Za-z0-9_-]+): `)
	// leadRe is an error's leading field path: "lockout: …", "par.request_uri_ttl must …".
	leadRe = regexp.MustCompile(`^([a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)*)(?::| )`)
	// itemRe is an error about one item of a list or mapping: "client app: …".
	itemRe = regexp.MustCompile(`^(client|resource|upstream|group|attribute|role) "?([^":\s]+)"?: `)
)

// items are where an error's "client app" is: the list (or mapping) and the key that
// names its items.
var items = map[string]struct{ list, key string }{
	"client":    {"clients", "client_id"},
	"resource":  {"resources", "url"},
	"upstream":  {"upstreams", "id"},
	"group":     {"groups", "name"},
	"attribute": {"attributes", "name"},
	"role":      {"roles", ""},
}

func errLine(msg string) int {
	if m := lineRe.FindStringSubmatch(msg); m != nil {
		n, _ := strconv.Atoi(m[1])
		return n
	}
	return 0
}

// placeError is the loader's error as a Problem, at the field it names when it names one.
func placeError(msg string, root *yaml.Node, schema []Field) Problem {
	msg = strings.TrimPrefix(msg, "config: ")
	p := Problem{Path: []Step{}, Code: ProblemInvalid, Message: msg, Line: errLine(msg)}
	rest := msg
	if m := realmErrRe.FindStringSubmatch(rest); m != nil {
		p.Realm, rest = m[1], rest[len(m[0]):]
	}
	rest = lineRe.ReplaceAllString(rest, "")
	rest = strings.TrimLeft(rest, ": ")
	// An item of a list ("client app: …"), found by the key that names it.
	fields := schema
	if m := itemRe.FindStringSubmatch(rest); m != nil {
		it := items[m[1]]
		list := valueIn(root, p.Realm, []string{it.list})
		f, ok := fieldAt(schema, []string{it.list})
		if list != nil && ok {
			switch {
			case it.key == "" && list.Kind == yaml.MappingNode && mapValue(list, m[2]) != nil && f.Value != nil:
				p.Path = []Step{{Key: it.list}, {Key: m[2]}}
				p.Field = it.list + ".*"
				return p
			case it.key != "" && list.Kind == yaml.SequenceNode && f.Item != nil:
				for i, e := range list.Content {
					if id := mapValue(resolve(e), it.key); id != nil && id.Value == m[2] {
						p.Path = []Step{{Key: it.list}, {Index: i, IsIndex: true}}
						p.Field = it.list + ".[]"
						return placeIn(p, rest[len(m[0]):], f.Item.Fields, resolve(e), nil)
					}
				}
			}
		}
		return p
	}
	var shared *yaml.Node
	if p.Realm != "" {
		shared = valueRoot(root, "")
	}
	return placeIn(p, rest, fields, valueRoot(root, p.Realm), shared)
}

// valueRoot is the top of the file, or of a realm's entry.
func valueRoot(root *yaml.Node, realm string) *yaml.Node {
	if realm == "" {
		return root
	}
	if rs := mapValue(root, "realms"); rs != nil && rs.Kind == yaml.SequenceNode {
		for _, e := range rs.Content {
			if id := mapValue(resolve(e), "id"); id != nil && id.Value == realm {
				return resolve(e)
			}
		}
	}
	return nil
}

// placeIn finds the field an error's text starts with, among fields, whose values are at
// node, and adds it to p's path.
func placeIn(p Problem, rest string, fields []Field, node, shared *yaml.Node) Problem {
	// The longest leading run of keys that the fields have: "lockout", then "duration" in
	// "lockout: duration at most 24h".
	var keys []string
	var last Field
	for {
		m := leadRe.FindStringSubmatch(rest)
		if m == nil {
			break
		}
		parts := strings.Split(m[1], ".")
		found := 0
		for _, part := range parts {
			j := slices.IndexFunc(fields, func(f Field) bool { return f.Name == part })
			if j < 0 {
				break
			}
			keys = append(keys, part)
			found++
			last = fields[j]
			fields = last.Fields
		}
		if found == 0 || found < len(parts) {
			break
		}
		rest = strings.TrimLeft(rest[len(m[1]):], ": ")
	}
	if len(keys) == 0 {
		return p
	}
	for _, k := range keys {
		p.Path = append(p.Path, Step{Key: k})
	}
	if p.Field != "" {
		p.Field += "." + strings.Join(keys, ".")
	} else {
		p.Field = strings.Join(keys, ".")
	}
	f := last
	if f.Doc == nil && len(f.Options) == 0 {
		return p
	}
	// A value past the field's limits, or not among its options.
	walk := func(v *yaml.Node) *yaml.Node {
		for _, k := range keys {
			v = mapValue(v, k)
		}
		return v
	}
	v := walk(node)
	if v == nil && shared != nil {
		v = walk(shared) // the realm doesn't set it: the top level's value is the one checked
	}
	if v == nil || v.Kind != yaml.ScalarNode {
		return p
	}
	if len(f.Options) > 0 && !slices.Contains(f.Enum, v.Value) {
		p.Code = ProblemNotOption
		return p
	}
	if f.Doc != nil {
		if f.Min != "" && compare(f.Kind, v.Value, f.Min) < 0 {
			p.Code, p.Limit = ProblemTooSmall, f.Min
		} else if f.Max != "" && compare(f.Kind, v.Value, f.Max) > 0 {
			p.Code, p.Limit = ProblemTooLarge, f.Max
		}
	}
	return p
}

// fieldAt is the schema's field at a path of keys.
func fieldAt(fields []Field, keys []string) (Field, bool) {
	var f Field
	for _, k := range keys {
		j := slices.IndexFunc(fields, func(x Field) bool { return x.Name == k })
		if j < 0 {
			return f, false
		}
		f = fields[j]
		fields = f.Fields
	}
	return f, true
}

// valueIn is the node at keys, at the top of the file or in a realm's entry.
func valueIn(root *yaml.Node, realm string, keys []string) *yaml.Node {
	n := valueRoot(root, realm)
	for _, k := range keys {
		n = mapValue(n, k)
	}
	return n
}

func mapValue(n *yaml.Node, key string) *yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return resolve(n.Content[i+1])
		}
	}
	return nil
}

// compare orders two values of a numeric or duration field (0 when either doesn't read).
func compare(kind, a, b string) int {
	switch kind {
	case KindDuration:
		x, err1 := time.ParseDuration(a)
		y, err2 := time.ParseDuration(b)
		if err1 != nil || err2 != nil {
			return 0
		}
		return cmpOrdered(x, y)
	case KindInt, KindFloat:
		x, err1 := strconv.ParseFloat(a, 64)
		y, err2 := strconv.ParseFloat(b, 64)
		if err1 != nil || err2 != nil {
			return 0
		}
		return cmpOrdered(x, y)
	}
	return 0
}

func cmpOrdered[T int64 | float64 | time.Duration](a, b T) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}
