//go:build linux

// Command linuxservice is the VPN service on Ubuntu. The system starts it, as root. It starts itself once more to share a network.
package main

import (
	"fmt"
	"os"

	"wintray/internal/vpn/linux"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == linux.ShareArg {
		if linux.Share() != nil { // it said why
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "--clear" { // the hook that removes the app, and a person whose service does not start any more
		if err := linux.Clear(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if err := linux.Run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
