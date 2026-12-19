// Package catalogen makes the config field catalogue (internal/config/catalog.json) from
// the doc comments and tags of the config types. `go generate ./internal/config` runs it;
// its tests fail when a field has no words or the file is out of date.
package catalogen

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"

	"gopkg.in/yaml.v3"

	"github.com/Imposter/gatehouse/internal/config"
)

// Tags are the struct tags a field's Doc takes, besides yaml.
var Tags = []string{"default", "min", "max", "unit", "example", "needs", "file", "advanced", "docs"}

// A Field is one field of the config file, where its Go declaration is.
type Field struct {
	Path string
	// Type and Name are the Go struct type and field the path comes from.
	Type, Name string
	Tag        reflect.StructTag
	// Kind is the field's kind, as the schema has it.
	Kind string
}

var (
	durationType    = reflect.TypeFor[config.Duration]()
	timeDuration    = reflect.TypeFor[time.Duration]()
	unmarshalerType = reflect.TypeFor[yaml.Unmarshaler]()
)

// Fields are every field of the config file, in the schema's order.
func Fields() []Field {
	var out []Field
	walk(reflect.TypeFor[config.Config](), "", nil, &out)
	return out
}

func walk(t reflect.Type, path string, seen []reflect.Type, out *[]Field) {
	for i := range t.NumField() {
		sf := t.Field(i)
		if !sf.IsExported() {
			continue
		}
		name, opts, _ := strings.Cut(sf.Tag.Get("yaml"), ",")
		if name == "-" {
			continue
		}
		ft := sf.Type
		for ft.Kind() == reflect.Pointer {
			ft = ft.Elem()
		}
		if slices.Contains(strings.Split(opts, ","), "inline") {
			if ft.Kind() == reflect.Struct {
				walk(ft, path, seen, out)
			}
			continue
		}
		if name == "" {
			name = strings.ToLower(sf.Name)
		}
		p := name
		if path != "" {
			p = path + "." + name
		}
		f := Field{Path: p, Type: t.Name(), Name: sf.Name, Tag: sf.Tag, Kind: kind(sf.Type)}
		*out = append(*out, f)
		inner(sf.Type, p, seen, out)
	}
}

// inner walks into a type's fields: an object's, a list's item's, a mapping's value's.
func inner(t reflect.Type, path string, seen []reflect.Type, out *[]Field) {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t == durationType || t == timeDuration || reflect.PointerTo(t).Implements(unmarshalerType) || t.Implements(unmarshalerType) {
		return
	}
	switch t.Kind() {
	case reflect.Slice, reflect.Array:
		inner(t.Elem(), path+".[]", seen, out)
	case reflect.Map:
		if t.Key().Kind() == reflect.String {
			inner(t.Elem(), path+".*", seen, out)
		}
	case reflect.Struct:
		if !slices.Contains(seen, t) {
			walk(t, path, append(seen, t), out)
		}
	}
}

func kind(t reflect.Type) string {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch {
	case t == durationType || t == timeDuration:
		return config.KindDuration
	case reflect.PointerTo(t).Implements(unmarshalerType) || t.Implements(unmarshalerType):
		return config.KindAny
	}
	switch t.Kind() {
	case reflect.String:
		return config.KindString
	case reflect.Bool:
		return config.KindBool
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return config.KindInt
	case reflect.Float32, reflect.Float64:
		return config.KindFloat
	case reflect.Slice, reflect.Array:
		return config.KindList
	case reflect.Map:
		return config.KindMap
	case reflect.Struct:
		return config.KindObject
	}
	return config.KindAny
}

// Comments are the doc comments of the config types' fields in dir's Go files (tests
// left out), by "Type.Field".
func Comments(dir string) (map[string]string, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, parser.ParseComments)
		if err != nil {
			return nil, err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			ts, ok := n.(*ast.TypeSpec)
			if !ok {
				return true
			}
			st, ok := ts.Type.(*ast.StructType)
			if !ok {
				return true
			}
			for _, fl := range st.Fields.List {
				text := ""
				if fl.Doc != nil {
					text = fl.Doc.Text()
				}
				for _, id := range fl.Names {
					out[ts.Name.Name+"."+id.Name] = text
				}
			}
			return false
		})
	}
	return out, nil
}

var labelRe = regexp.MustCompile(`^([^\s:][^:]{0,58}[^\s:]|[^\s:]): `)

// Parse is a doc comment's label and help: "Label: help." in its first paragraph.
func Parse(comment string) (label, help string, err error) {
	para, _, _ := strings.Cut(strings.TrimSpace(comment), "\n\n")
	para = strings.Join(strings.Fields(para), " ")
	m := labelRe.FindStringSubmatch(para)
	if m == nil {
		return "", "", fmt.Errorf(`doesn't start "Label: "`)
	}
	label, help = m[1], strings.TrimSpace(para[len(m[0]):])
	switch {
	case !unicode.IsUpper([]rune(label)[0]):
		return "", "", fmt.Errorf("label %q doesn't start with a capital", label)
	case strings.HasSuffix(label, "."):
		return "", "", fmt.Errorf("label %q ends with a full stop", label)
	case help == "":
		return "", "", fmt.Errorf("no help after the label")
	case !unicode.IsUpper([]rune(help)[0]) && !unicode.IsDigit([]rune(help)[0]) && !strings.HasPrefix(help, "`"):
		return "", "", fmt.Errorf("help %q doesn't start a sentence", help)
	case !strings.HasSuffix(help, ".") && !strings.HasSuffix(help, ")") && !strings.HasSuffix(help, "?"):
		return "", "", fmt.Errorf("help doesn't end with a full stop")
	}
	return label, help, nil
}

// Build makes the catalogue from the Go files in dir. problems lists each field it couldn't
// describe, and why.
func Build(dir string) (cat config.CatalogFile, problems []string, err error) {
	comments, err := Comments(dir)
	if err != nil {
		return cat, nil, err
	}
	cat.Fields = map[string]config.Doc{}
	for _, f := range Fields() {
		where := fmt.Sprintf("%s (%s.%s)", f.Path, f.Type, f.Name)
		comment, ok := comments[f.Type+"."+f.Name]
		if !ok {
			problems = append(problems, where+": no declaration found")
			continue
		}
		label, help, perr := Parse(comment)
		if perr != nil {
			problems = append(problems, where+": "+perr.Error())
			continue
		}
		d := config.Doc{
			Label: label, Help: help,
			Default: f.Tag.Get("default"), Min: f.Tag.Get("min"), Max: f.Tag.Get("max"),
			Unit: f.Tag.Get("unit"), Example: f.Tag.Get("example"), Needs: f.Tag.Get("needs"),
			File: f.Tag.Get("file"), Docs: f.Tag.Get("docs"),
		}
		switch f.Tag.Get("advanced") {
		case "", "false":
		case "true":
			d.Advanced = true
		default:
			problems = append(problems, where+`: advanced is "true" or left out`)
		}
		cat.Fields[f.Path] = d
	}
	sort.Strings(problems)
	return cat, problems, nil
}

// Encode is the catalogue as catalog.json holds it.
func Encode(cat config.CatalogFile) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(cat); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// Messages are the catalogue's English words as the UI's config field catalog holds them
// (ui/locales/config/en.json): "field.<path>.label" and ".help" for each field, and
// "option.<path>.<value>.label" and ".help" for each value of a field with a fixed set.
func Messages(cat config.CatalogFile) map[string]string {
	out := map[string]string{}
	for path, d := range cat.Fields {
		out["field."+path+".label"] = d.Label
		out["field."+path+".help"] = d.Help
	}
	for path, opts := range config.Options() {
		for _, o := range opts {
			out["option."+path+"."+o.Value+".label"] = o.Label
			if o.Help != "" {
				out["option."+path+"."+o.Value+".help"] = o.Help
			}
		}
	}
	return out
}

// LocaleDir is the UI's config field catalogs' directory, from the config package's.
const LocaleDir = "../../ui/locales/config"

// EncodeMessages is a catalog file's JSON: keys sorted, two-space indent, a final newline.
func EncodeMessages[T any](m map[string]T) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(m); err != nil { // encoding/json sorts a map's keys
		return nil, err
	}
	return b.Bytes(), nil
}

// Write makes the catalogue from dir's Go files and writes dir/catalog.json, the UI's
// English config field catalog, docs/config-reference.md and docs/config.schema.json. It fails, writing nothing, when a field can't be described.
func Write(dir string) error {
	cat, problems, err := Build(dir)
	if err != nil {
		return err
	}
	if len(problems) > 0 {
		return fmt.Errorf("%d fields can't be described:\n  %s", len(problems), strings.Join(problems, "\n  "))
	}
	b, err := Encode(cat)
	if err != nil {
		return err
	}
	en, err := EncodeMessages(Messages(cat))
	if err != nil {
		return err
	}
	js, err := JSONSchema(cat)
	if err != nil {
		return err
	}
	for name, data := range map[string][]byte{"catalog.json": b, LocaleDir + "/en.json": en, ReferenceFile: Reference(cat), JSONSchemaFile: js} {
		if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(name)), data, 0o644); err != nil {
			return err
		}
	}
	return nil
}
