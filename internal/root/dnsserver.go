package root

// The DNS server for the devices: dnsmasq, its blocklists, its counts, and one more of it for each exit in use.

var dnsServerCommands = map[string]command{}

// dnsPID is our own dnsmasq, or with a slot that of an exit; 0 when it does not run.
func (h *Helper) dnsPID(slot int) int { return 0 }

// restartDNS starts dnsmasq again with the files as they are.
func (c *Call) restartDNS() error { return die("not written yet") }

type dnsApplied struct {
	OK        bool `json:"ok"`
	Restarted bool `json:"restarted"`
	Unchanged bool `json:"unchanged,omitempty"`
	Blocked   int  `json:"blocked"`
}

// applyDNS writes the configuration from what is saved, has dnsmasq check it, and restarts it when it changed.
func (c *Call) applyDNS(restart bool) (dnsApplied, error) {
	return dnsApplied{}, die("not written yet")
}

// applyExitDNS runs one dnsmasq for each exit in use, whose questions leave through that exit.
func (c *Call) applyExitDNS(st *netState) error { return die("not written yet") }

type exitDNS struct {
	State   string   `json:"state"` // ok, or why its questions do not leave through the exit
	Servers []string `json:"servers"`
}

// exitDNSState says for each device with an exit whether its DNS leaves there too. home: those that go out here now.
func (c *Call) exitDNSState(st *netState, home []string) (map[string]exitDNS, error) {
	return nil, die("not written yet")
}
