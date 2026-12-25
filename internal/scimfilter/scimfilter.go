// Package scimfilter parses and evaluates SCIM filters.
package scimfilter

import (
	"encoding/json"
	"errors"
	"strings"
	"unicode"
)

// SCIM filters (RFC 7644 §3.4.2.2): attribute comparisons (eq ne co sw ew gt ge lt le pr),
// and, or, not, parentheses and value paths (emails[type eq "work"]), parsed into a tree
// and evaluated against a resource through Attributes (the values a resource has at a path).
// Nothing in a filter ever reaches the database: resources are matched in memory.

type Filter struct {
	op          string // and, or, not, or a comparison: eq, ne, co, sw, ew, gt, ge, lt, le, pr
	left, right *Filter
	attr        string // the attribute path, lowercase ("emails.value", "name.givenname")
	value       literal
	sub         *Filter // a value path's filter (emails[...])
}

// literal is a comparison value: a string, a boolean or null (numbers are compared as
// their text).
type literal struct {
	str    string
	isBool bool
	b      bool
	null   bool
}

// Element is one value of a multi-valued attribute (an email, a member), for value
// paths: its sub-attributes. Exact: its value compares case-exactly (an ID).
type Element struct {
	Value, Type, Display string
	Primary, Exact       bool
}

// Attributes is what a resource exposes to filters: an attribute path's values, the elements
// of a multi-valued attribute, and whether a path compares case-exactly.
type Attributes interface {
	Values(path string) []string
	Elements(attr string) []Element
	CaseExact(path string) bool
}

var errInvalid = errors.New("invalid filter")

const maxFilterLen = 2048

// Parse reads a filter.
func Parse(s string) (*Filter, error) {
	if len(s) > maxFilterLen {
		return nil, errInvalid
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
		return nil, errInvalid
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
				return errInvalid
			}
			var v string
			if err := json.Unmarshal([]byte(s[i:j+1]), &v); err != nil {
				return errInvalid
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
					return errInvalid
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
	return errInvalid
}

const maxFilterDepth = 16

func (p *filterParser) or(depth int) (*Filter, error) {
	l, err := p.and(depth)
	if err != nil {
		return nil, err
	}
	for p.keyword("or") {
		r, err := p.and(depth)
		if err != nil {
			return nil, err
		}
		l = &Filter{op: "or", left: l, right: r}
	}
	return l, nil
}

func (p *filterParser) and(depth int) (*Filter, error) {
	l, err := p.not(depth)
	if err != nil {
		return nil, err
	}
	for p.keyword("and") {
		r, err := p.not(depth)
		if err != nil {
			return nil, err
		}
		l = &Filter{op: "and", left: l, right: r}
	}
	return l, nil
}

func (p *filterParser) not(depth int) (*Filter, error) {
	if depth > maxFilterDepth {
		return nil, errInvalid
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
		return &Filter{op: "not", left: f}, nil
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

func (p *filterParser) comparison(depth int) (*Filter, error) {
	t := p.peek()
	if t == nil || t.kind != "word" {
		return nil, errInvalid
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
		return &Filter{op: "path", attr: attr, sub: sub}, nil
	}
	if p.keyword("pr") {
		return &Filter{op: "pr", attr: attr}, nil
	}
	op := p.peek()
	if op == nil || op.kind != "word" {
		return nil, errInvalid
	}
	opName := strings.ToLower(op.text)
	known := false
	for _, o := range filterOps {
		known = known || o == opName
	}
	if !known {
		return nil, errInvalid
	}
	p.pos++
	v := p.peek()
	if v == nil {
		return nil, errInvalid
	}
	p.pos++
	var val literal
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
		return nil, errInvalid
	}
	return &Filter{op: opName, attr: attr, value: val}, nil
}

// match evaluates the filter against a resource.
func (f *Filter) Match(a Attributes) bool {
	switch f.op {
	case "and":
		return f.left.Match(a) && f.right.Match(a)
	case "or":
		return f.left.Match(a) || f.right.Match(a)
	case "not":
		return !f.left.Match(a)
	case "path":
		for _, el := range a.Elements(f.attr) {
			if f.sub.Match(elementAttributes{el}) {
				return true
			}
		}
		return false
	}
	vals := a.Values(f.attr)
	if f.op == "pr" {
		return len(vals) > 0
	}
	if f.value.null {
		return (f.op == "eq") == (len(vals) == 0)
	}
	exact := a.CaseExact(f.attr)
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

// elementAttributes exposes one element of a multi-valued attribute to a value path's filter.
type elementAttributes struct{ el Element }

func (e elementAttributes) Values(path string) []string {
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
func (e elementAttributes) Elements(string) []Element  { return nil }
func (e elementAttributes) CaseExact(path string) bool { return path == "value" && e.el.Exact }

// Present is the filter that matches whatever has the attribute (attr pr).
func Present(attr string) *Filter { return &Filter{op: "pr", attr: attr} }

// Equals returns the text a filter that only says "attr eq text" compares with.
func (f *Filter) Equals(attr string) (string, bool) {
	return f.value.str, f.op == "eq" && f.attr == attr
}

// MatchElement reports whether one value of a multi-valued attribute matches: what a value
// path (emails[type eq "work"]) selects.
func (f *Filter) MatchElement(el Element) bool { return f.Match(elementAttributes{el}) }
