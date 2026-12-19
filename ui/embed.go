// Package ui holds the built React app (ui/dist), embedded into the Gatehouse binary.
// Rebuild it with `npm ci && npm run build` in this folder; dist is committed so a plain
// `go build` works without Node.
package ui

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var dist embed.FS

// FS returns the built app: index.html and assets/.
func FS() fs.FS {
	sub, err := fs.Sub(dist, "dist")
	if err != nil {
		panic(err)
	}
	return sub
}

// The message catalogs, one JSON file per locale (locales/<tag>.json): the UI's text and the
// account emails'. en.json is the source every other catalog translates.
//
//go:embed locales/*.json
var locales embed.FS

// Locales returns the message catalogs: <tag>.json files.
func Locales() fs.FS {
	sub, err := fs.Sub(locales, "locales")
	if err != nil {
		panic(err)
	}
	return sub
}

// The config field catalogs, one JSON file per locale (locales/config/<tag>.json): the
// words for each field of the config file, which only the admin console loads. en.json is
// made by `go generate ./internal/config` from the config types' comments; each other file
// holds, for each key, its text and the English it translates ({"text", "source"}).
//
//go:embed locales/config/*.json
var configLocales embed.FS

// ConfigLocales returns the config field catalogs: <tag>.json files.
func ConfigLocales() fs.FS {
	sub, err := fs.Sub(configLocales, "locales/config")
	if err != nil {
		panic(err)
	}
	return sub
}
