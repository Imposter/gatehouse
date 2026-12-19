package config

import (
	"encoding/json"
	"strconv"

	"gopkg.in/yaml.v3"
)

// JSONSchemaID is where the schema is published, for an editor's yaml-language-server line:
//
//	# yaml-language-server: $schema=https://raw.githubusercontent.com/Imposter/gatehouse/main/docs/config.schema.json
const JSONSchemaID = "https://raw.githubusercontent.com/Imposter/gatehouse/main/docs/config.schema.json"

// JSONSchema is a JSON Schema (draft 2020-12) for the config file, for editors: each
// field's label as its title and its help as its description, its default, its options and
// its numeric limits. It is looser than loading: ${NAME} references pass wherever a value
// goes, and what depends on other fields (a limit only checked when a feature is on, a
// field required by another) is left to `gatehouse check-config`.
type JSONSchema struct {
	Schema      string          `json:"$schema,omitempty"`
	ID          string          `json:"$id,omitempty"`
	Title       string          `json:"title,omitempty"`
	Description string          `json:"description,omitempty"`
	Type        string          `json:"type,omitempty"`
	Enum        []string        `json:"enum,omitempty"`
	Const       json.RawMessage `json:"const,omitempty"`
	Pattern     string          `json:"pattern,omitempty"`
	Minimum     *float64        `json:"minimum,omitempty"`
	Maximum     *float64        `json:"maximum,omitempty"`
	Default     json.RawMessage `json:"default,omitempty"`
	Examples    []string        `json:"examples,omitempty"`
	// Properties are an object's fields, by key.
	Properties map[string]*JSONSchema `json:"properties,omitempty"`
	// AdditionalProperties is false for an object (the file is read strictly), or a
	// mapping's value.
	AdditionalProperties json.RawMessage `json:"additionalProperties,omitempty"`
	Items                *JSONSchema     `json:"items,omitempty"`
	AnyOf                []*JSONSchema   `json:"anyOf,omitempty"`
}

const (
	envRefPattern   = `^\$\{[A-Za-z_][A-Za-z0-9_]*\}$`
	durationPattern = `^(\$\{[A-Za-z_][A-Za-z0-9_]*\}|0|[-+]?(([0-9]+(\.[0-9]*)?|\.[0-9]+)(ns|us|µs|μs|ms|s|m|h))+)$`
)

// ConfigJSONSchema is the config file's JSON Schema, from the fields (Schema's).
func ConfigJSONSchema(fields []Field) *JSONSchema {
	root := object(fields)
	// realms is read on its own: a list of entries, each with an id and the settings of
	// the top level that aren't the whole server's.
	entry := &JSONSchema{Type: "object", Properties: map[string]*JSONSchema{}, AdditionalProperties: json.RawMessage("false")}
	for k, v := range root.Properties {
		if !IsServerKey(k) {
			entry.Properties[k] = v
		}
	}
	entry.Properties["id"] = &JSONSchema{Type: "string", Pattern: realmIDRe.String(), Title: "Realm ID",
		Description: "The realm's short name, in its URLs: 1-63 lowercase letters, digits, - and _."}
	root.Properties["realms"] = &JSONSchema{Type: "array", Items: entry, Title: "Realms",
		Description: "Several realms in one server, each with its own issuer, users and settings; a realm takes the top level's settings where it doesn't set its own. See https://github.com/Imposter/gatehouse/blob/main/docs/configuration.md#realms."}
	root.Schema = "https://json-schema.org/draft/2020-12/schema"
	root.ID = JSONSchemaID
	root.Title = "Gatehouse configuration"
	root.Description = "The gatehouse.yaml file. See docs/config-reference.md."
	return root
}

func object(fields []Field) *JSONSchema {
	s := &JSONSchema{Type: "object", Properties: map[string]*JSONSchema{}, AdditionalProperties: json.RawMessage("false")}
	for _, f := range fields {
		s.Properties[f.Name] = fieldSchema(f)
	}
	return s
}

func fieldSchema(f Field) *JSONSchema {
	var s *JSONSchema
	switch f.Kind {
	case KindObject:
		s = object(f.Fields)
	case KindList:
		s = &JSONSchema{Type: "array", Items: fieldSchema(*f.Item)}
	case KindMap:
		v, _ := json.Marshal(fieldSchema(*f.Value))
		s = &JSONSchema{Type: "object", AdditionalProperties: v}
	case KindString:
		s = &JSONSchema{Type: "string"}
		if len(f.Enum) > 0 {
			// A choice, or a ${NAME} reference to one.
			s = &JSONSchema{AnyOf: []*JSONSchema{{Type: "string", Enum: f.Enum}, {Type: "string", Pattern: envRefPattern}}}
		}
	case KindDuration:
		s = &JSONSchema{AnyOf: []*JSONSchema{{Type: "string", Pattern: durationPattern}, {Const: json.RawMessage("0")}}}
	case KindInt, KindFloat, KindBool:
		typ := map[string]string{KindInt: "integer", KindFloat: "number", KindBool: "boolean"}[f.Kind]
		v := &JSONSchema{Type: typ}
		if f.Doc != nil && f.Kind != KindBool {
			v.Minimum, v.Maximum = number(f.Min), number(f.Max)
		}
		s = &JSONSchema{AnyOf: []*JSONSchema{v, {Type: "string", Pattern: envRefPattern}}}
	default:
		s = &JSONSchema{}
	}
	if f.Doc != nil {
		s.Title = f.Label
		s.Description = f.Help
		if f.Docs != "" {
			s.Description += " See https://github.com/Imposter/gatehouse/blob/main/docs/" + f.Docs + "."
		}
		s.Default = jsonValue(f.Default)
		if f.Example != "" && (f.Kind == KindString || f.Kind == KindDuration) {
			s.Examples = []string{f.Example}
		}
	}
	return s
}

// number is a limit as a number, or nil (none, or not a number: a duration's).
func number(s string) *float64 {
	if s == "" {
		return nil
	}
	n, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return nil
	}
	return &n
}

// jsonValue is a default, written as YAML, as JSON (nil when it is none, or isn't one).
func jsonValue(src string) json.RawMessage {
	if src == "" {
		return nil
	}
	var v any // whatever the YAML holds: a scalar, or a list of them
	if yaml.Unmarshal([]byte(src), &v) != nil {
		return nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return b
}
