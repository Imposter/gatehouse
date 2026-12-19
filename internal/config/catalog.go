package config

import (
	_ "embed"
	"encoding/json"
	"sync"
)

//go:generate go run ./catalogen/gen

// The field catalogue: what each field of the config file is for, in words, with the
// limits and links a form or the CLI shows. It is made by `go generate` from the doc
// comments and tags of the config types (see catalogen), so the words live next to the
// field they describe.
//
// A field's doc comment is "Label: help." The label names the field for people ("Lock
// duration"); the help is its first paragraph, in full sentences. Later paragraphs are
// notes for developers and are left out. Tags add what a program uses:
//
//	default:"15m"     what leaving the field out means
//	min:"1m" max:"24h" the limits the loader enforces (numbers, or durations)
//	unit:"attempts"   what a number counts
//	example:"smtp.example.com"
//	needs:"sms"       a setting the field only works with
//	file:"password_file" the field that reads the same secret from a file
//	advanced:"true"   rarely changed: forms fold it away
//	docs:"configuration.md#account-lockout"

// Doc is one field's entry in the catalogue.
type Doc struct {
	Label    string `json:"label"`
	Help     string `json:"help"`
	Default  string `json:"default,omitempty"`
	Min      string `json:"min,omitempty"`
	Max      string `json:"max,omitempty"`
	Unit     string `json:"unit,omitempty"`
	Example  string `json:"example,omitempty"`
	Needs    string `json:"needs,omitempty"`
	File     string `json:"file,omitempty"`
	Advanced bool   `json:"advanced,omitempty"`
	Docs     string `json:"docs,omitempty"`
}

// CatalogFile is the catalogue as stored: each field's Doc, by path (the yaml keys joined
// with ".", "[]" for a list's item, "*" for a mapping's value).
type CatalogFile struct {
	Fields map[string]Doc `json:"fields"`
}

//go:embed catalog.json
var catalogJSON []byte

var catalog = sync.OnceValue(func() map[string]Doc {
	var c CatalogFile
	if err := json.Unmarshal(catalogJSON, &c); err != nil {
		panic("config: catalog.json: " + err.Error())
	}
	return c.Fields
})

// Catalog is every field's Doc, by path.
func Catalog() map[string]Doc { return catalog() }

// CatalogJSON is catalog.json as embedded.
func CatalogJSON() []byte { return catalogJSON }
