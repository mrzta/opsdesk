// Command service is the VPN service. It is started by Windows, by its own fixed children
// (Windows Update, and running an update it has checked), and by the installer for its three
// fixed steps. The only values it takes are an account number and a version, both checked.
package main

import (
	"os"
	"slices"

	"wintray/internal/vpn/win"
	"wintray/internal/winupd"
)

func main() {
	args := os.Args[1:]
	if slices.Equal(args, []string{winupd.WorkerArg}) {
		if winupd.RunServiceWorker() != nil {
			os.Exit(1)
		}
		return
	}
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
	case len(args) == 2 && args[0] == win.ApplyArg:
		err = win.Apply(args[1])
	default:
		os.Exit(2)
	}
	if err != nil {
		os.Exit(1)
	}
}
