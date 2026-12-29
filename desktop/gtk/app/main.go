//go:build linux

// The app on Ubuntu. It starts the window (..), and talks to the service (cmd/linuxservice).
package main

import "wintray/internal/ui"

func main() { ui.Run() }
