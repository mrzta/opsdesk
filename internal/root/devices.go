package root

// Devices: added, switched, removed; their profiles and keys; and WireGuard itself, checked after a restart.

var deviceCommands = map[string]command{}

// withNewKeys adds the keys that are being tried to a configuration for "wg syncconf".
func (c *Call) withNewKeys(conf string) string { return conf }

// endNewKeys ends the new keys that nobody confirmed in time.
func (c *Call) endNewKeys() error { return die("not written yet") }

// restartWireGuard restarts the interface and waits until its port and every device are back.
func (c *Call) restartWireGuard() error { return die("not written yet") }
