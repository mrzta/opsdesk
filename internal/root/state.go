package root

import (
	"cmp"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/mrzta/opsdesk/internal/secretbox"
)

// ---- network.json: what the Network page and the exit nodes want

type netState struct {
	LANAccess      bool              `json:"lan_access"`
	LANSubnet      string            `json:"lan_subnet"`
	ClientToClient bool              `json:"client_to_client"`
	Links          map[string]*link  `json:"links,omitempty"`       // who offers their internet or LAN
	Exits          map[string]string `json:"exits,omitempty"`       // device: the exit it goes out through
	ExitHome       []string          `json:"exit_home,omitempty"`   // devices that may go out here while their exit is down
	Direct         []string          `json:"exit_direct,omitempty"` // devices that connect to their exit by themselves
}

// link is a tunnel to a node that offers something: a device of this VPN, or a public VPN provider.
type link struct {
	Slot     int      `json:"slot"` // 1 to linkMax: its name, its addresses, its routing table
	Pub      string   `json:"pub"`
	Exit     bool     `json:"exit"`
	LANs     []string `json:"lans"`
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

// ---- dns-zone.json: the internal names

type zoneState struct {
	Enabled bool        `json:"enabled"`
	Zone    string      `json:"zone,omitempty"`
	Records []record    `json:"records"`
	Extra   []extraZone `json:"extra,omitzero"`
}

type record struct {
	Domain string `json:"domain"`
	Answer string `json:"answer"`
	Kind   string `json:"kind"`   // A, AAAA
	Source string `json:"source"` // auto: a device's own name; manual
	Name   string `json:"name"`
}

type extraZone struct {
	Zone    string `json:"zone"`
	Devices bool   `json:"devices"` // device names answer there too
}

var zoneRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)

func validZone(zone string) bool {
	return len(zone) >= 4 && len(zone) <= 253 && zoneRe.MatchString(zone)
}

func (h *Helper) zoneFile() string { return filepath.Join(h.State, "dns-zone.json") }

func (h *Helper) loadZone() *zoneState {
	st := &zoneState{}
	if !readJSON(h.zoneFile(), st) {
		st = &zoneState{}
	}
	if st.Records == nil {
		st.Records = []record{}
	}
	for i := range st.Records { // an older file has a device's name as it was typed
		st.Records[i].Domain = strings.ToLower(st.Records[i].Domain)
	}
	return st
}

func (h *Helper) saveZone(st *zoneState) error { return writeJSON(h.zoneFile(), st, 0o644) }

var renderedZone = regexp.MustCompile(`(?m)^local=/([^/\s]+)/\s*$`)

// refreshZone reads which domain is the main one. An old installation has it only in the DNS server's own
// configuration.
func (c *Call) refreshZone() {
	c.zone = c.loadZone().Zone
	if c.zone == "" {
		if m := renderedZone.FindStringSubmatch(readText(filepath.Join(c.dnsDir(), "zone.conf"))); m != nil {
			c.zone = m[1]
		}
	}
	if !validZone(c.zone) {
		c.zone = ""
	}
}

func (c *Call) persistZone() error {
	if st := c.loadZone(); c.zone != "" && st.Zone != c.zone {
		st.Zone = c.zone
		return c.saveZone(st)
	}
	return nil
}

// extraZones are the domains besides the main one.
func (c *Call) extraZones() []extraZone {
	var out []extraZone
	for _, z := range c.loadZone().Extra {
		if validZone(z.Zone) && z.Zone != c.zone && !slices.ContainsFunc(out, func(o extraZone) bool { return o.Zone == z.Zone }) {
			out = append(out, z)
		}
	}
	return out
}

// zones is every domain answered here, the main one first.
func (c *Call) zones() []string {
	var out []string
	if c.zone != "" {
		out = append(out, c.zone)
	}
	for _, z := range c.extraZones() {
		out = append(out, z.Zone)
	}
	return out
}

// zoneOf is the domain a name belongs to (the longest that fits), or "".
func zoneOf(name string, zones []string) string {
	best := ""
	for _, z := range zones {
		if (name == z || strings.HasSuffix(name, "."+z)) && len(z) > len(best) {
			best = z
		}
	}
	return best
}

func (c *Call) needZone() error {
	if c.zone == "" {
		return die("no internal DNS zone is set; turn on internal names and choose a domain first")
	}
	return nil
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

// seal and unseal are for a credential that is kept in a file.
func (h *Helper) seal(value, purpose string) (string, error) {
	return secretbox.Seal(value, purpose, h.State)
}

func (h *Helper) unseal(value, purpose string) (string, error) {
	return secretbox.Unseal(value, purpose, h.State)
}
