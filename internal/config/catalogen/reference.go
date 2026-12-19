package catalogen

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Imposter/gatehouse/internal/config"
)

// The files go generate writes beside the catalogue, from the config directory.
const (
	ReferenceFile  = "../../docs/config-reference.md"
	JSONSchemaFile = "../../docs/config.schema.json"
)

// JSONSchema is the config file's JSON Schema with the catalogue's words, as written to
// docs/config.schema.json.
func JSONSchema(cat config.CatalogFile) ([]byte, error) {
	b, err := json.MarshalIndent(config.ConfigJSONSchema(config.SchemaFrom(cat.Fields, nil)), "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

var kindText = map[string]string{
	config.KindString: "text", config.KindInt: "whole number", config.KindFloat: "number",
	config.KindBool: "true or false", config.KindDuration: "duration", config.KindObject: "section",
	config.KindAny: "any YAML",
}

func typeText(f config.Field) string {
	switch f.Kind {
	case config.KindList:
		return "list of " + plural(typeText(*f.Item))
	case config.KindMap:
		return "mapping of names to " + plural(typeText(*f.Value))
	}
	return kindText[f.Kind]
}

func plural(s string) string {
	switch {
	case s == "text", s == "any YAML", strings.HasPrefix(s, "true"):
		return s
	case strings.HasPrefix(s, "list") || strings.HasPrefix(s, "mapping"):
		return s
	}
	return s + "s"
}

// cell is text for a Markdown table cell.
func cell(s string) string {
	return strings.NewReplacer("|", `\|`, "\n", " ").Replace(s)
}

// Reference is docs/config-reference.md: every setting and its fields, with their words,
// types, defaults and limits, from the catalogue.
func Reference(cat config.CatalogFile) []byte {
	var b bytes.Buffer
	b.WriteString(`# Configuration reference

<!-- Made by go generate ./internal/config from the Go doc comments of the config types.
     Don't edit it here: change the comment, then run go generate. -->

Every key of ` + "`gatehouse.yaml`" + `, by top-level setting, in the order the admin console
lists them. A key left out takes its default. [Configuration](configuration.md) explains how
the pieces fit together; this page is the list.

- ` + "`gatehouse config explain PATH`" + ` says the same about one field (` + "`gatehouse config explain lockout.duration`" + `).
- ` + "`gatehouse config schema`" + ` prints a [JSON Schema](config.schema.json) of the file. An editor with the
  YAML language server checks the file and completes keys with this first line:

  ` + "```yaml" + `
  # yaml-language-server: $schema=` + config.JSONSchemaID + `
  ` + "```" + `

- Paths: ` + "`a.b`" + ` is key ` + "`b`" + ` in section ` + "`a`" + `; ` + "`a[].b`" + ` is key ` + "`b`" + ` of each item of list ` + "`a`" + `;
  ` + "`a.*.b`" + ` is key ` + "`b`" + ` of each value of mapping ` + "`a`" + `.
- Any value can be written as ` + "`${NAME}`" + `, read from the environment when the file loads.
- With a ` + "`realms`" + ` list, a realm's entry takes the same keys as the top level, except the
  server's own (their help says "Server-wide").

`)
	fields := config.SchemaFrom(cat.Fields, nil)
	for _, f := range fields {
		fmt.Fprintf(&b, "## `%s`", f.Name)
		if f.Doc != nil {
			fmt.Fprintf(&b, ": %s", f.Label)
		}
		b.WriteString("\n\n")
		if f.Restart {
			b.WriteString("A change waits for a restart.\n\n")
		}
		b.WriteString("| Key | Type | Default | What it is |\n|---|---|---|---|\n")
		rows(&b, f, f.Name)
		b.WriteString("\n")
	}
	return b.Bytes()
}

// rows writes a table row for the field at path, then one for each field under it.
func rows(b *bytes.Buffer, f config.Field, path string) {
	if f.Doc != nil {
		var what []string
		what = append(what, "**"+f.Label+"**. "+f.Help)
		for _, o := range f.Options {
			s := fmt.Sprintf("`%s`: %s", o.Value, o.Label)
			if o.Help != "" {
				s += ". " + o.Help
			}
			what = append(what, s)
		}
		switch {
		case f.Min != "" && f.Max != "":
			what = append(what, fmt.Sprintf("From `%s` to `%s`.", f.Min, f.Max))
		case f.Min != "":
			what = append(what, fmt.Sprintf("At least `%s`.", f.Min))
		case f.Max != "":
			what = append(what, fmt.Sprintf("At most `%s`.", f.Max))
		}
		if f.Unit != "" {
			what = append(what, "Unit: "+f.Unit+".")
		}
		if f.Needs != "" {
			what = append(what, fmt.Sprintf("Needs `%s` set up.", f.Needs))
		}
		if f.Example != "" {
			what = append(what, fmt.Sprintf("Example: `%s`.", f.Example))
		}
		if f.Advanced {
			what = append(what, "Advanced.")
		}
		if f.Docs != "" {
			what = append(what, fmt.Sprintf("[More](%s).", f.Docs))
		}
		def := ""
		if f.Default != "" {
			def = "`" + f.Default + "`"
		}
		fmt.Fprintf(b, "| `%s` | %s | %s | %s |\n", path, cell(typeText(f)), cell(def), cell(strings.Join(what, " ")))
	}
	switch f.Kind {
	case config.KindObject:
		for _, c := range f.Fields {
			rows(b, c, path+"."+c.Name)
		}
	case config.KindList:
		if f.Item.Kind == config.KindObject {
			for _, c := range f.Item.Fields {
				rows(b, c, path+"[]."+c.Name)
			}
		}
	case config.KindMap:
		if f.Value.Kind == config.KindObject {
			for _, c := range f.Value.Fields {
				rows(b, c, path+".*."+c.Name)
			}
		}
	}
}
