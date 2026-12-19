// Command gen writes internal/config/catalog.json; `go generate ./internal/config` runs it
// in that directory.
package main

import (
	"fmt"
	"os"

	"github.com/Imposter/gatehouse/internal/config/catalogen"
)

func main() {
	if err := catalogen.Write("."); err != nil {
		fmt.Fprintln(os.Stderr, "catalogen:", err)
		os.Exit(1)
	}
}
