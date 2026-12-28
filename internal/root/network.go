package root

// The network: the firewall rules, who reaches the LAN and each other, exit nodes and VPN providers.

var networkCommands = map[string]command{}

// applyNetwork makes the firewall, the links and the routes what st says. Doing it twice changes nothing.
func (c *Call) applyNetwork(st *netState) error { return die("not written yet") }
