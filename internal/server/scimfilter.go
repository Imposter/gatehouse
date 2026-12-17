package server

import (
	"encoding/json"
	"errors"
	"strings"
	"unicode"
)

// SCIM filters (RFC 7644 §3.4.2.2): attribute comparisons (eq ne co sw ew gt ge lt le pr),
// and, or, not, parentheses and value paths (emails[type eq "work"]), parsed into a tree
// and evaluated against a resource through scimAttrs (the values a resource has at a path).
// Nothing in a filter ever reaches the database: resources are matched in memory.

type scimFilter struct {
	op          string // and, or, not, or a comparison: eq, ne, co, sw, ew, gt, ge, lt, le, pr
	left, right *scimFilter
	attr        string // the attribute path, lowercase ("emails.value", "name.givenname")
	value       scimValue
	sub         *scimFilter // a value path's filter (emails[...])
}

// scimValue is a comparison value: a string, a boolean or null (numbers are compared as
// their text).
type scimValue struct {
	str    string
	isBool bool
	b      bool
	null   bool
}

// scimElement is one value of a multi-valued attribute (an email, a member), for value
// paths: its sub-attributes. Exact: its value compares case-exactly (an ID).
type scimElement struct {
	Value, Type, Display string
	Primary, Exact       bool
}

// scimAttrs is what a resource exposes to filters: an attribute path's values, the elements
// of a multi-valued attribute, and whether a path compares case-exactly.
type scimAttrs interface {
	values(path string) []string
	elements(attr string) []scimElement
	caseExact(path string) bool
}

var errBadFilter = errors.New("invalid filter")

const maxFilterLen = 2048

func parseSCIMFilter(s string) (*scimFilter, error) {
	if len(s) > maxFilterLen {
		return nil, errBadFilter
	}
	p := &filterParser{toks: nil}
	if err := p.lex(s); err != nil {
		return nil, err
	}
	f, err := p.or(0)
	if err != nil {
		return nil, err
	}
	if p.pos != len(p.toks) {
		return nil, errBadFilter
	}
	return f, nil
}

type filterTok struct {
	kind string // word, string, (, ), [, ]
	text string
}

type filterParser struct {
	toks []filterTok
	pos  int
}

func (p *filterParser) lex(s string) error {
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == ' ' || c == '\t':
			i++
		case c == '(' || c == ')' || c == '[' || c == ']':
			p.toks = append(p.toks, filterTok{kind: string(c)})
			i++
		case c == '"':
			// A JSON string: find its end, honouring escapes.
			j := i + 1
			for ; j < len(s) && s[j] != '"'; j++ {
				if s[j] == '\\' {
					j++
				}
			}
			if j >= len(s) {
				return errBadFilter
			}
			var v string
			if err := json.Unmarshal([]byte(s[i:j+1]), &v); err != nil {
				return errBadFilter
			}
			p.toks = append(p.toks, filterTok{kind: "string", text: v})
			i = j + 1
		default:
			j := i
			for j < len(s) && s[j] != ' ' && s[j] != '\t' && !strings.ContainsRune("()[]\"", rune(s[j])) {
				j++
			}
			w := s[i:j]
			for _, r := range w {
				if !(unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune(".:_-$+", r)) {
					return errBadFilter
				}
			}
			p.toks = append(p.toks, filterTok{kind: "word", text: w})
			i = j
		}
	}
	return nil
}

func (p *filterParser) peek() *filterTok {
	if p.pos < len(p.toks) {
		return &p.toks[p.pos]
	}
	return nil
}

func (p *filterParser) keyword(k string) bool {
	if t := p.peek(); t != nil && t.kind == "word" && strings.EqualFold(t.text, k) {
		p.pos++
		return true
	}
	return false
}

func (p *filterParser) expect(kind string) error {
	if t := p.peek(); t != nil && t.kind == kind {
		p.pos++
		return nil
	}
	return errBadFilter
}

const maxFilterDepth = 16

func (p *filterParser) or(depth int) (*scimFilter, error) {
	l, err := p.and(depth)
	if err != nil {
		return nil, err
	}
	for p.keyword("or") {
		r, err := p.and(depth)
		if err != nil {
			return nil, err
		}
		l = &scimFilter{op: "or", left: l, right: r}
	}
	return l, nil
}

func (p *filterParser) and(depth int) (*scimFilter, error) {
	l, err := p.not(depth)
	if err != nil {
		return nil, err
	}
	for p.keyword("and") {
		r, err := p.not(depth)
		if err != nil {
			return nil, err
		}
		l = &scimFilter{op: "and", left: l, right: r}
	}
	return l, nil
}

func (p *filterParser) not(depth int) (*scimFilter, error) {
	if depth > maxFilterDepth {
		return nil, errBadFilter
	}
	if p.keyword("not") {
		if err := p.expect("("); err != nil {
			return nil, err
		}
		f, err := p.or(depth + 1)
		if err != nil {
			return nil, err
		}
		if err := p.expect(")"); err != nil {
			return nil, err
		}
		return &scimFilter{op: "not", left: f}, nil
	}
	if t := p.peek(); t != nil && t.kind == "(" {
		p.pos++
		f, err := p.or(depth + 1)
		if err != nil {
			return nil, err
		}
		return f, p.expect(")")
	}
	return p.comparison(depth)
}

var filterOps = []string{"eq", "ne", "co", "sw", "ew", "gt", "ge", "lt", "le"}

func (p *filterParser) comparison(depth int) (*scimFilter, error) {
	t := p.peek()
	if t == nil || t.kind != "word" {
		return nil, errBadFilter
	}
	p.pos++
	attr := strings.ToLower(t.text)
	if n := p.peek(); n != nil && n.kind == "[" {
		// A value path: attr[filter], optionally followed by .subAttr (not in a filter).
		p.pos++
		sub, err := p.or(depth + 1)
		if err != nil {
			return nil, err
		}
		if err := p.expect("]"); err != nil {
			return nil, err
		}
		return &scimFilter{op: "path", attr: attr, sub: sub}, nil
	}
	if p.keyword("pr") {
		return &scimFilter{op: "pr", attr: attr}, nil
	}
	op := p.peek()
	if op == nil || op.kind != "word" {
		return nil, errBadFilter
	}
	opName := strings.ToLower(op.text)
	known := false
	for _, o := range filterOps {
		known = known || o == opName
	}
	if !known {
		return nil, errBadFilter
	}
	p.pos++
	v := p.peek()
	if v == nil {
		return nil, errBadFilter
	}
	p.pos++
	var val scimValue
	switch {
	case v.kind == "string":
		val.str = v.text
	case v.kind == "word" && (strings.EqualFold(v.text, "true") || strings.EqualFold(v.text, "false")):
		val.isBool, val.b = true, strings.EqualFold(v.text, "true")
		val.str = strings.ToLower(v.text)
	case v.kind == "word" && strings.EqualFold(v.text, "null"):
		val.null = true
	case v.kind == "word" && strings.Trim(v.text, "0123456789.-+eE") == "":
		val.str = v.text
	default:
		return nil, errBadFilter
	}
	return &scimFilter{op: opName, attr: attr, value: val}, nil
}

// match evaluates the filter against a resource.
func (f *scimFilter) match(a scimAttrs) bool {
	switch f.op {
	case "and":
		return f.left.match(a) && f.right.match(a)
	case "or":
		return f.left.match(a) || f.right.match(a)
	case "not":
		return !f.left.match(a)
	case "path":
		for _, el := range a.elements(f.attr) {
			if f.sub.match(elementAttrs{el}) {
				return true
			}
		}
		return false
	}
	vals := a.values(f.attr)
	if f.op == "pr" {
		return len(vals) > 0
	}
	if f.value.null {
		return (f.op == "eq") == (len(vals) == 0)
	}
	exact := a.caseExact(f.attr)
	want := f.value.str
	if !exact {
		want = strings.ToLower(want)
	}
	for _, v := range vals {
		if !exact {
			v = strings.ToLower(v)
		}
		if compare(f.op, v, want) {
			return true
		}
	}
	return f.op == "ne" && len(vals) == 0
}

func compare(op, v, want string) bool {
	switch op {
	case "eq":
		return v == want
	case "ne":
		return v != want
	case "co":
		return strings.Contains(v, want)
	case "sw":
		return strings.HasPrefix(v, want)
	case "ew":
		return strings.HasSuffix(v, want)
	case "gt":
		return v > want
	case "ge":
		return v >= want
	case "lt":
		return v < want
	case "le":
		return v <= want
	}
	return false
}

// elementAttrs exposes one element of a multi-valued attribute to a value path's filter.
type elementAttrs struct{ el scimElement }

func (e elementAttrs) values(path string) []string {
	v := ""
	switch path {
	case "value":
		v = e.el.Value
	case "type":
		v = e.el.Type
	case "display":
		v = e.el.Display
	case "primary":
		v = "false"
		if e.el.Primary {
			v = "true"
		}
	}
	if v == "" {
		return nil
	}
	return []string{v}
}
func (e elementAttrs) elements(string) []scimElement { return nil }
func (e elementAttrs) caseExact(path string) bool    { return path == "value" && e.el.Exact }
