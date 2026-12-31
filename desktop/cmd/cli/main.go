//go:build linux

// Command cli is OpsDesk VPN in a terminal, for a Linux PC without a screen: opsdesk-vpn join <link>. It asks the service
// (../linuxservice), which has the VPN. The code is ../../internal/ui/cli_linux.go.
package main

import (
	"os"

	"wintray/internal/ui"
)

func main() { os.Exit(ui.CLI(os.Args[1:])) }
