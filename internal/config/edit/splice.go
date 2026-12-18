package edit

import (
	"bytes"
	"reflect"
	"strings"

	"gopkg.in/yaml.v3"
)

// Writing an edited file so that only what changed changes. Encoding the whole document
// anew would rewrite the rest too: quotes the YAML encoder adds (a URL in a [flow list]),
// spacing, indentation. Instead the top-level settings, and the entries of a top-level list
// of mappings (clients, upstreams, realms, ...), that weren't changed are copied from the
// file as read, and only the others are encoded. If the result doesn't read back as the
// document does, the whole document is encoded instead.

// snapshot records a copy of every node of n as it is now.
func snapshot(n *yaml.Node, into map[*yaml.Node]*yaml.Node) *yaml.Node {
	c := *n
	c.Content = nil
	for _, x := range n.Content {
		c.Content = append(c.Content, snapshot(x, into))
	}
	into[n] = &c
	return &c
}

// unchanged reports whether a node of the document is as it was read (comments included).
func (d *Doc) unchanged(n *yaml.Node) bool {
	o := d.orig[n]
	if o == nil {
		return false
	}
	var same func(a, b *yaml.Node) bool
	same = func(a, b *yaml.Node) bool {
		if a.Kind != b.Kind || a.Tag != b.Tag || a.Value != b.Value || a.Style != b.Style || a.Anchor != b.Anchor ||
			a.HeadComment != b.HeadComment || a.LineComment != b.LineComment || a.FootComment != b.FootComment || len(a.Content) != len(b.Content) {
			return false
		}
		for i := range a.Content {
			if d.orig[a.Content[i]] != b.Content[i] || !same(a.Content[i], b.Content[i]) {
				return false
			}
		}
		return true
	}
	return same(n, o)
}

// segments splits lines [from, to) at the given starting lines (1-based, ascending): each
// starts at its line, less the comment and blank lines just above it, and runs to the
// next. pre is the lines before the first.
func segments(lines []string, from, to int, starts []int) (pre [2]int, segs [][2]int) {
	begin := make([]int, len(starts))
	for i, l := range starts {
		b := l - 1 // 0-based
		floor := from
		if i > 0 {
			floor = starts[i-1] // the previous entry's own line stays its own
		}
		for b-1 >= floor {
			t := strings.TrimSpace(lines[b-1])
			if t != "" && !strings.HasPrefix(t, "#") {
				break
			}
			b--
		}
		begin[i] = b
	}
	if len(begin) == 0 {
		return [2]int{from, to}, nil
	}
	pre = [2]int{from, begin[0]}
	for i := range begin {
		end := to
		if i+1 < len(begin) {
			end = begin[i+1]
		}
		segs = append(segs, [2]int{begin[i], end})
	}
	return pre, segs
}

// blanks is the blank lines a segment starts with, kept when what it holds is written anew
// (the encoder writes comments, not the spacing around them).
func blanks(lines []string, seg [2]int) string {
	var b strings.Builder
	for i := seg[0]; i < seg[1] && strings.TrimSpace(lines[i]) == ""; i++ {
		b.WriteString(lines[i])
	}
	return b.String()
}

func encodeNode(n *yaml.Node) (string, bool) {
	var b bytes.Buffer
	e := yaml.NewEncoder(&b)
	e.SetIndent(2)
	if e.Encode(n) != nil || e.Close() != nil {
		return "", false
	}
	return b.String(), true
}

func indent(s, by string) string {
	ls := strings.Split(strings.TrimSuffix(s, "\n"), "\n")
	for i, l := range ls {
		if l != "" {
			ls[i] = by + l
		}
	}
	return strings.Join(ls, "\n") + "\n"
}

// splice writes the document from the file as read, anew only where it changed; ok is
// false if it can't (full is the document encoded whole, to check against).
func (d *Doc) splice(full []byte) ([]byte, bool) {
	if len(d.raw) == 0 {
		return nil, false
	}
	m := d.root.Content[0]
	om := d.orig[m]
	if !block(m, yaml.MappingNode) || !block(om, yaml.MappingNode) {
		return nil, false
	}
	lines := strings.SplitAfter(string(d.raw), "\n")
	if lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	} else {
		lines[len(lines)-1] += "\n"
	}
	s, ok := d.spliceMap(lines, 0, len(lines), m, om)
	if !ok {
		return nil, false
	}
	got := []byte(s)
	// It must read as the document does.
	var a, b any
	if yaml.Unmarshal(got, &a) != nil || yaml.Unmarshal(full, &b) != nil || !reflect.DeepEqual(a, b) {
		return nil, false
	}
	return got, true
}

// block is a block-style (not [flow]) collection of that kind with something in it.
func block(n *yaml.Node, kind yaml.Kind) bool {
	return n != nil && n.Kind == kind && n.Style&yaml.FlowStyle == 0 && len(n.Content) > 0
}

// ascending: each line after the one before, within [from, to).
func ascending(lines []int, from, to int) bool {
	for i, l := range lines {
		if l-1 < from || l-1 >= to || (i > 0 && l <= lines[i-1]) {
			return false
		}
	}
	return true
}

// prefixed puts prefix before the first line of s and as many spaces before the others.
func prefixed(s, prefix string) string {
	ls := strings.Split(strings.TrimSuffix(s, "\n"), "\n")
	pad := strings.Repeat(" ", len(prefix))
	for i, l := range ls {
		switch {
		case i == 0:
			ls[i] = prefix + l
		case l != "":
			ls[i] = pad + l
		}
	}
	return strings.Join(ls, "\n") + "\n"
}

// spliceMap writes the mapping m, read as om from lines [from, to): its unchanged pairs as
// they were, those whose value is a changed block collection spliced in turn, the others
// anew where they stood (new ones last).
func (d *Doc) spliceMap(lines []string, from, to int, m, om *yaml.Node) (string, bool) {
	var starts []int
	for i := 0; i < len(om.Content); i += 2 {
		starts = append(starts, om.Content[i].Line)
	}
	if !ascending(starts, from, to) {
		return "", false
	}
	first := om.Content[0]
	firstLine := lines[first.Line-1]
	if first.Column-1 > len(firstLine) {
		return "", false
	}
	lead := firstLine[:first.Column-1] // "  " or, in a list, "  - "
	if strings.TrimSpace(lead) != "" && (len(m.Content) == 0 || d.orig[m.Content[0]] != first) {
		return "", false // the "-" line's key is gone or moved: write the entry anew
	}
	pre, segs := segments(lines, from, to, starts)
	segOf := map[*yaml.Node][2]int{}
	for i := 0; i < len(om.Content); i += 2 {
		segOf[om.Content[i]] = segs[i/2]
	}
	var out strings.Builder
	out.WriteString(strings.Join(lines[pre[0]:pre[1]], ""))
	for i := 0; i+1 < len(m.Content); i += 2 {
		k, v := m.Content[i], m.Content[i+1]
		ok := d.orig[k]
		seg, inFile := segOf[ok]
		if inFile && d.unchanged(k) && d.unchanged(v) {
			out.WriteString(strings.Join(lines[seg[0]:seg[1]], ""))
			continue
		}
		if inFile && d.unchanged(k) {
			if body, good := d.spliceValue(lines, ok.Line, seg[1], v, d.orig[v]); good {
				out.WriteString(strings.Join(lines[seg[0]:ok.Line], ""))
				out.WriteString(body)
				continue
			}
		}
		prefix := strings.Repeat(" ", len(lead))
		if inFile {
			out.WriteString(blanks(lines, seg))
			l := lines[ok.Line-1]
			if ok.Column-1 > len(l) {
				return "", false
			}
			prefix = l[:ok.Column-1]
		}
		s, good := encodeNode(&yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: []*yaml.Node{k, v}})
		if !good {
			return "", false
		}
		out.WriteString(prefixed(s, prefix))
	}
	return out.String(), true
}

// spliceValue writes a changed block collection whose lines are [from, to).
func (d *Doc) spliceValue(lines []string, from, to int, v, ov *yaml.Node) (string, bool) {
	switch {
	case block(v, yaml.MappingNode) && block(ov, yaml.MappingNode):
		return d.spliceMap(lines, from, to, v, ov)
	case block(v, yaml.SequenceNode) && block(ov, yaml.SequenceNode):
		return d.spliceSeq(lines, from, to, v, ov)
	}
	return "", false
}

// spliceSeq writes the list v, read as ov from lines [from, to): its unchanged entries as
// they were, changed mappings spliced in turn, the others anew at the list's indentation.
func (d *Doc) spliceSeq(lines []string, from, to int, v, ov *yaml.Node) (string, bool) {
	var starts []int
	dash := map[*yaml.Node]string{} // an entry -> the text before its "-"
	for _, e := range ov.Content {
		starts = append(starts, e.Line)
		l := lines[e.Line-1]
		j := strings.Index(l, "-")
		if j < 0 || strings.TrimSpace(l[:j]) != "" || j >= e.Column-1 {
			return "", false
		}
		dash[e] = l[:j]
	}
	if !ascending(starts, from, to) {
		return "", false
	}
	pre, segs := segments(lines, from, to, starts)
	segOf := map[*yaml.Node][2]int{}
	for i, e := range ov.Content {
		segOf[e] = segs[i]
	}
	var out strings.Builder
	out.WriteString(strings.Join(lines[pre[0]:pre[1]], ""))
	for _, e := range v.Content {
		o := d.orig[e]
		seg, inFile := segOf[o]
		if inFile && d.unchanged(e) {
			out.WriteString(strings.Join(lines[seg[0]:seg[1]], ""))
			continue
		}
		if inFile && block(e, yaml.MappingNode) && block(o, yaml.MappingNode) {
			if body, good := d.spliceMap(lines, seg[0], seg[1], e, o); good {
				out.WriteString(body)
				continue
			}
		}
		prefix := dash[ov.Content[0]]
		if inFile {
			out.WriteString(blanks(lines, seg))
			prefix = dash[o]
		}
		s, good := encodeNode(&yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Content: []*yaml.Node{e}})
		if !good {
			return "", false
		}
		out.WriteString(indent(s, prefix))
	}
	return out.String(), true
}
