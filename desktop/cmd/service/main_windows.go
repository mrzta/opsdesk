// Command service is the VPN service. It is started by Windows, by itself to run an
// update it has checked, and by the installer for its three
// fixed steps. The only values it takes are an account number and a version, both checked.
package main

import (
	"os"
	"slices"

	"wintray/internal/vpn/win"
)

func main() {
	args := os.Args[1:]
	var err error
	switch {
	case len(args) == 0: // started by Windows; by hand it ends at once
		err = win.Run()
	case len(args) == 2 && args[0] == "--configure":
		err = win.Configure(args[1])
	case slices.Equal(args, []string{"--unregister"}):
		err = win.Unregister()
	case slices.Equal(args, []string{"--uninstalled"}):
		err = win.Uninstalled()
	case slices.Equal(args, []string{"--lift"}): // by the installer when it takes an update back, and by hand when the service is broken
		err = win.Lift()
	case slices.Equal(args, []string{win.ShareArg}): // for the shared network, by the service
		err = win.Share()
	case len(args) == 2 && args[0] == win.ApplyArg:
		err = win.Apply(args[1])
	default:
		os.Exit(2)
	}
	if err != nil {
		os.Exit(1)
	}
}
