// Command songbird is the single binary of the Songbird Control Plane:
// the CLI and, later, the daemon (docs/detailed-design/control-plane.md §3).
package main

import (
	"os"

	"github.com/songbird-fw/songbird-fw/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr))
}
