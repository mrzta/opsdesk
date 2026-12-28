package root

// DNS as the devices see it: what their profiles say, whether it answers, and the internal names.

import "time"

var dnsCommands = map[string]command{}

type dnsAnswer struct {
	Server    string   `json:"server"`
	TestName  string   `json:"test_name"`
	Reachable bool     `json:"reachable"` // any answer, also "no such name"
	Protocol  string   `json:"protocol"`
	MS        *int     `json:"ms"`
	Rcode     *int     `json:"rcode"`
	Answers   []string `json:"answers"`
	Detail    string   `json:"detail"`
}

// askDNS asks a server for a name, over UDP and then TCP.
func (c *Call) askDNS(server, name, kind string, most time.Duration) dnsAnswer { return dnsAnswer{} }

// dnsAnswers asks our own DNS server for a name it answers by itself, so it says nothing about the internet.
func (c *Call) dnsAnswers(server string) dnsAnswer { return dnsAnswer{} }

// saveClientDNS sets what new devices use as DNS. Unless force, both servers must answer.
func (c *Call) saveClientDNS(dns1, dns2, test string, force bool) (map[string]any, error) {
	return nil, die("not written yet")
}

// deviceRecords are the names of this server and of every device, in each domain that has them.
func (c *Call) deviceRecords() ([]record, error) { return nil, die("not written yet") }

// reconcile makes the saved names those of the devices as they are now, and tells the DNS server.
func (c *Call) reconcile(force bool) (added, removed []record, err error) {
	return nil, nil, die("not written yet")
}
