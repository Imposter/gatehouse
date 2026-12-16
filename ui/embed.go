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
