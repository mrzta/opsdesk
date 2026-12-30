package win

import "wintray/internal/vpn/firewall"

// Lift opens a PC whose service left it closed and does not come back. It needs administrator rights, and it does not
// disconnect: a service that starts again closes again.
func Lift() error { return firewall.Lift() }
