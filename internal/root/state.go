package root

import (
	"cmp"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/mrzta/opsdesk/internal/secretbox"
)

// ---- network.json: what the Network page and the exit nodes want

type netState struct {
	LANAccess      bool                `json:"lan_access"`
	LANSubnet      string              `json:"lan_subnet"`
	ClientToClient bool                `json:"client_to_client"`
	Links          map[string]*link    `json:"links,omitempty"`        // who offers their internet or LAN
	Exits          map[string]string   `json:"exits,omitempty"`        // device: the exit it goes out through
	ExitHome       []string            `json:"exit_home,omitempty"`    // devices that may go out here while their exit is down
	Direct         []string            `json:"exit_direct,omitempty"`  // devices that connect to their exit by themselves
	Names          map[string]string   `json:"names,omitempty"`        // of the devices: name, address
	Ending         string              `json:"ending,omitempty"`       // of all names, as the owner chose it; "": there are no names
	EndingAlone    bool                `json:"ending_alone,omitempty"` // nobody on the internet has it, so nobody is asked for one
	OwnNames       map[string]string   `json:"own_names,omitempty"`    // those that a person wrote
	Reach          map[string][]string `json:"reach,omitempty"`        // what a device may reach here (reach.go)
	Outside        map[string]string   `json:"exit_address,omitempty"` // and with one tunnel for both ends: their address there
}

// link is a tunnel to a node that offers something: a device of this VPN, or a public VPN provider.
type link struct {
	Slot     int      `json:"slot"` // 1 to linkMax: its name, its addresses, its routing table
	Pub      string   `json:"pub"`
	Exit     bool     `json:"exit"`
	LANs     []string `json:"lans"`
	For      []string `json:"for"` // the devices that may reach these LANs; null: all of them, an empty list: nobody
	Provider string   `json:"provider,omitempty"`
	Place    string   `json:"place,omitempty"`
	Endpoint string   `json:"endpoint,omitempty"`
	Address  string   `json:"address,omitempty"`
	Ask      string   `json:"ask,omitempty"` // an address of the provider's that answers

	Name string `json:"-"`
	IP   string `json:"-"` // in the VPN; a provider has none
}

const linkMax = 60

func (l *link) card() string { return fmt.Sprintf("opsx%d", l.Slot) }

func (h *Helper) netFile() string { return filepath.Join(h.State, "network.json") }

func (c *Call) loadNet() *netState {
	st := &netState{}
	if !readJSON(c.netFile(), st) {
		st = &netState{}
	}
	if st.LANSubnet == "" {
		st.LANSubnet = c.privateLAN()
	}
	return st
}

// saveNet refuses when the file is there but damaged: that reads as "no exits", and would let their devices out here.
func (h *Helper) saveNet(st *netState) error {
	if err := h.netIntact(); err != nil {
		return err
	}
	return writeJSON(h.netFile(), st, 0o644)
}

func (h *Helper) netIntact() error {
	if exists(h.netFile()) && !readJSON(h.netFile(), &netState{}) {
		return die("%s is damaged; restore a backup, so that no device loses its exit node", h.netFile())
	}
	return nil
}

// activeLinks are the links whose node still exists, is on and offers something, by slot.
func (c *Call) activeLinks(st *netState) ([]*link, error) {
	if len(st.Links) == 0 {
		return nil, nil
	}
	all, err := c.devices()
	if err != nil {
		return nil, err
	}
	var out []*link
	for name, l := range st.Links {
		l.Name, l.IP = name, ""
		i := slices.IndexFunc(all, func(d device) bool { return d.Name == name && d.Enabled })
		if l.Provider == "" && i >= 0 {
			l.IP = all[i].IP
		}
		if (l.Provider != "" || i >= 0) && l.Pub != "" && (l.Exit || len(l.LANs) > 0) {
			out = append(out, l)
		}
	}
	slices.SortFunc(out, func(a, b *link) int { return cmp.Compare(a.Slot, b.Slot) })
	return out, nil
}

// exitChoices is which device goes out through which exit. One that is off or gone stays chosen, and blocked.
func (c *Call) exitChoices(st *netState) (map[string]string, error) {
	out := map[string]string{}
	if len(st.Exits) == 0 {
		return out, nil
	}
	all, err := c.devices()
	for _, d := range all {
		if exit, ok := st.Exits[d.Name]; ok {
			out[d.Name] = exit
		}
	}
	return out, err
}

// ---- small things that more than one part needs

func (h *Helper) dnsDir() string  { return filepath.Join(h.State, "dns") }
func (h *Helper) dnsConf() string { return filepath.Join(h.Etc, "dnsmasq.conf") }

// dnsOn: devices are given this server's DNS. It also counts while it does not answer: names that do not work are
// noticed, names asked somewhere else are not.
func (h *Helper) dnsOn() bool { return exists(h.dnsConf()) }

// ownServer is a DNS server on a private address: someone's own, which looks names up from where it stands.
func ownServer(upstream string) bool {
	host, _, _ := strings.Cut(upstream, "#")
	a, err := netip.ParseAddr(host)
	return err == nil && !public(a)
}

// actionLog adds a line about the network to the log of what was done.
func (h *Helper) actionLog(before, after, note string) {
	h.logAction("net_apply", strings.TrimSpace(fmt.Sprintf("before=%s after=%s %s", before, after, note)))
}

// logAction adds a line to that log. It never fails a change.
func (h *Helper) logAction(action, text string) {
	line := fmt.Sprintf("%s action=%s %s", time.Now().Format("2006-01-02T15:04:05-0700"), action, text)
	f, err := os.OpenFile(filepath.Join(h.Log, "actions.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644) //nolint:gosec // the web interface shows it
	if err == nil {
		_, _ = f.WriteString(line + "\n")
		_ = f.Close()
	}
}

// unseal is for a credential that is kept in a file.
func (h *Helper) unseal(value, purpose string) (string, error) {
	return secretbox.Unseal(value, purpose, h.State)
}
