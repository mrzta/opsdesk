// Command sandbox runs the root helper in one folder, with stand-ins for WireGuard and the firewall: for tests and
// for working on OpsDesk without a server.
//
//	sandbox DIR helper COMMAND [ARGUMENTS]
package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/mrzta/opsdesk/internal/root"
)

func main() {
	if len(os.Args) < 3 || os.Args[2] != "helper" {
		fmt.Fprintln(os.Stderr, "usage: sandbox DIR helper COMMAND [ARGUMENTS]")
		os.Exit(2)
	}
	dir, err := filepath.Abs(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(root.Sandbox(dir).Main(os.Args[3:], os.Stdin, os.Stdout, os.Stderr))
}
