package root

import (
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// WireGuard's files, all in Helper.WG:
//
//	<iface>.conf         one block for each device: "### begin NAME ###", its [Peer], "### end NAME ###"; each line of
//	                     a device that is off starts with "#[disabled] "
//	configs/clients.txt  NAME PUBLICKEY CREATED IPV4-AS-A-NUMBER
//	configs/NAME.conf    the device's own profile
//	keys/NAME_{priv,pub,psk}
//	keys/NAME_was           once a device has changed its key: the one that it has, then those from before, the newest first
const disabled = "#[disabled] "

var offRe = regexp.MustCompile(`(?m)^#\[disabled\] ### begin (\S+) ###`)

type device struct {
	Name    string `json:"name"`
	Pubkey  string `json:"pubkey"`
	Created int64  `json:"created"`
	IP      string `json:"ip"`
	IP6     string `json:"ip6"`
	Enabled bool   `json:"enabled"`
	Was     string `json:"was,omitempty"` // its keys from before, in a list for the interface: with another one it is still the same device
}

const wasMost = 20

// was are the keys that a device had before. Whoever got its name later has another key, so that is not theirs.
func (c *Call) was(d device) []string {
	keys := strings.Fields(readText(c.keyFile(d.Name, "was")))
	if len(keys) < 2 || keys[0] != d.Pubkey {
		return nil
	}
	return keys[1:]
}

// withWas is devices for the interface.
func (c *Call) withWas() ([]device, error) {
	all, err := c.devices()
	for i := range all {
		all[i].Was = strings.Join(c.was(all[i]), " ")
	}
	return all, err
}

type peer struct {
	Pubkey    string `json:"pubkey"`
	Endpoint  string `json:"endpoint"`
	Allowed   string `json:"allowed"`
	Handshake int64  `json:"handshake"`
	RX        int64  `json:"rx"`
	TX        int64  `json:"tx"`
	Keepalive int    `json:"keepalive"`
}

func (c *Call) wgConf() string                  { return filepath.Join(c.WG, c.iface+".conf") }
func (h *Helper) clientsFile() string           { return filepath.Join(h.configs(), "clients.txt") }
func (h *Helper) profile(name string) string    { return filepath.Join(h.configs(), name+".conf") }
func (h *Helper) keyFile(name, k string) string { return filepath.Join(h.WG, "keys", name+"_"+k) }

func ipNumber(a netip.Addr) uint32 { b := a.As4(); return binary.BigEndian.Uint32(b[:]) }

func numberIP(n uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], n)
	return netip.AddrFrom4(b)
}

// ip6 is a device's IPv6 address, or "" when the VPN has only IPv4: the VPN's network and the number that is the
// device's IPv4 address.
func (c *Call) ip6(ip netip.Addr) string {
	p, err := netip.ParsePrefix(c.server["SUBNET6"])
	if err != nil || !p.Addr().Is6() {
		return ""
	}
	b := p.Masked().Addr().As16()
	sum := uint64(binary.BigEndian.Uint32(b[12:])) + uint64(ipNumber(ip))
	binary.BigEndian.PutUint32(b[12:], uint32(sum)) //nolint:gosec // the network ends in zeros
	return netip.AddrFrom16(b).String()
}

// devices are the lines of clients.txt, with what <iface>.conf says about being off.
func (c *Call) devices() ([]device, error) {
	listed, err := os.ReadFile(c.clientsFile())
	if err != nil {
		if len(c.server) == 0 && os.IsNotExist(err) { // a new server, before it is set up
			return []device{}, nil
		}
		return nil, err
	}
	conf, err := os.ReadFile(c.wgConf())
	if err != nil {
		return nil, err
	}
	off := map[string]bool{}
	for _, m := range offRe.FindAllStringSubmatch(string(conf), -1) {
		off[m[1]] = true
	}
	out := []device{}
	for line := range strings.Lines(string(listed)) {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		created, err1 := strconv.ParseInt(f[2], 10, 64)
		number, err2 := strconv.ParseUint(f[3], 10, 32)
		if err1 != nil || err2 != nil {
			return nil, die("bad line in %s: %s", c.clientsFile(), quoted(f[0]))
		}
		ip := numberIP(uint32(number))
		out = append(out, device{f[0], f[1], created, ip.String(), c.ip6(ip), !off[f[0]], ""})
	}
	return out, nil
}

// device finds one by its name; one that does not exist is an error for the person who asked.
func (c *Call) device(name string) (device, error) {
	if !validName(name) {
		return device{}, die("invalid client name")
	}
	all, err := c.devices()
	if err != nil {
		return device{}, err
	}
	if i := slices.IndexFunc(all, func(d device) bool { return d.Name == name }); i >= 0 {
		return all[i], nil
	}
	return device{}, die("no such client")
}

// named is device() for a command whose first argument is the name.
func (c *Call) named(args []string) (device, error) {
	if len(args) == 0 {
		return device{}, die("invalid client name")
	}
	return c.device(args[0])
}

// dump is what WireGuard says now. Private and preshared keys go no further than here.
func (c *Call) dump() (port int, peers []peer, r result) {
	peers = []peer{}
	if r = c.run("wg", "show", c.iface, "dump"); r.code != 0 {
		return 0, peers, r
	}
	for i, line := range strings.Split(strings.TrimRight(r.out, "\n"), "\n") {
		f := strings.Split(line, "\t")
		if i == 0 && len(f) >= 3 {
			port = atoi(f[2])
		}
		if i == 0 || len(f) < 8 {
			continue
		}
		var n [3]int64
		bad := false
		for j := range n {
			var err error
			n[j], err = strconv.ParseInt(f[4+j], 10, 64)
			bad = bad || err != nil
		}
		if bad {
			continue
		}
		none := strings.NewReplacer("(none)", "")
		peers = append(peers, peer{f[0], none.Replace(f[2]), none.Replace(f[3]), n[0], n[1], n[2], atoi(f[7])})
	}
	return port, peers, r
}

func (c *Call) cmdList([]string) error {
	all, err := c.withWas()
	if err != nil {
		return err
	}
	return c.answer(all)
}

// cmdSnapshot is what the interface asks for every few seconds. An interface that is down is reported, no error.
func (c *Call) cmdSnapshot([]string) error {
	all, err := c.withWas()
	if err != nil {
		return err
	}
	port, peers, r := c.dump()
	state := map[string]any{"name": c.iface, "up": r.code == 0, "listen_port": nil, "error": ""}
	if port > 0 {
		state["listen_port"] = port
	}
	if r.code != 0 {
		state["error"] = r.why()
	}
	return c.answer(map[string]any{"clients": all, "peers": peers, "interface": state})
}

// key asks wg for a key: "genkey", "genpsk", or "pubkey" with the private one on stdin.
func (h *Helper) key(kind, stdin string) (string, error) {
	r := h.runFor(20*time.Second, stdin, "wg", kind)
	if key := strings.TrimSpace(r.out); r.code == 0 && keyRe.MatchString(key) {
		return key, nil
	}
	return "", fmt.Errorf("wg %s failed: %s", kind, r.why())
}

// syncWireGuard loads <iface>.conf into the running interface without cutting anybody off. One that is down reads
// the file when it starts.
//
// It takes no address of a device at its exit that is not there yet: that waits for its rules (applyOutside).
func (c *Call) syncWireGuard() error {
	out := c.outside(c.loadNet())
	if len(out) > 0 {
		taken := c.takenOutside()
		maps.DeleteFunc(out, func(_, ip string) bool { return !taken[ip] })
	}
	return c.syncWith(out)
}

// syncWith is that with these addresses of devices at their exits.
func (c *Call) syncWith(outside map[string]string) error {
	if _, _, r := c.dump(); r.code != 0 {
		return nil
	}
	r := c.run("wg-quick", "strip", c.iface)
	if r.code != 0 {
		return fmt.Errorf("WireGuard refused the configuration: %s", r.why())
	}
	// In WireGuard's own folder: AppArmor on the server lets wg read files there and nowhere else.
	path := filepath.Join(c.WG, ".opsdesk-sync")
	defer os.Remove(path) //nolint:errcheck // it holds the server's key
	if err := writeNew(path, c.withOutside(c.withNextKeys(c.withNewKeys(r.out)), outside), 0o600); err != nil {
		return err
	}
	if r = c.run("wg", "syncconf", c.iface, path); r.code != 0 {
		return fmt.Errorf("WireGuard refused the configuration: %s", r.why())
	}
	return nil
}

// WireGuard's interface can outlive the container (it is in the host's network), so what says since when it runs
// is kept with the state.
func (c *Call) sinceFile() string { return filepath.Join(c.State, "opsdesk-"+c.iface+".since") }

func (c *Call) wireGuardUp() bool { _, _, r := c.dump(); return r.code == 0 }

// StartWireGuard is for when the container starts. In the host's network it is up already when only the container
// was restarted, and nobody drops.
func (h *Helper) StartWireGuard() error {
	c := &Call{Helper: h}
	if err := c.load(); err != nil {
		return err
	}
	if !c.wireGuardUp() {
		c.hold()
	}
	return c.startWireGuard()
}

func (c *Call) startWireGuard() error {
	if c.wireGuardUp() {
		return nil
	}
	if r := c.run("wg-quick", "up", c.iface); r.code != 0 {
		return fmt.Errorf("WireGuard did not start: %s", r.why())
	}
	err := writeNew(c.sinceFile(), time.Now().Format("Mon 2006-01-02 15:04:05 MST")+"\n", 0o644)
	if len(c.nextKeys()) > 0 { // they are not in the file that was just read
		err = errors.Join(err, c.syncWireGuard())
	}
	return err
}

func (c *Call) stopWireGuard() error {
	if !c.wireGuardUp() {
		return nil
	}
	if r := c.run("wg-quick", "down", c.iface); r.code != 0 {
		return fmt.Errorf("WireGuard did not stop: %s", r.why())
	}
	return removeFile(c.sinceFile())
}

// setLine sets KEY to a value in one [section] of a configuration; an empty value takes the line away.
func setLine(text, section, key, value string) string {
	var out []string
	here, done := false, false
	line := key + " = " + value
	insert := func() { // before the empty lines and comments that end the section: a device's block begins with one
		at := len(out)
		for at > 0 && (strings.TrimSpace(out[at-1]) == "" || strings.HasPrefix(out[at-1], "#")) {
			at--
		}
		out, done = slices.Insert(out, at, line), true
	}
	for ln := range strings.SplitSeq(strings.TrimSuffix(text, "\n"), "\n") {
		head := strings.TrimSpace(ln)
		name, _, assigned := strings.Cut(head, "=")
		switch {
		case strings.HasPrefix(head, "["):
			if here && value != "" && !done {
				insert()
			}
			here = head == "["+section+"]" && !done
		case here && assigned && strings.EqualFold(strings.TrimSpace(name), key):
			if value != "" && !done {
				out = append(out, line)
			}
			done = true
			continue
		}
		out = append(out, ln)
	}
	if here && value != "" && !done {
		out = append(out, line)
	}
	return strings.Join(out, "\n") + "\n"
}

// profileList is a list in a device's profile, like the AllowedIPs of its [Peer]. nil: no such line.
func (h *Helper) profileList(name, section, key string) ([]string, error) {
	data, err := os.ReadFile(h.profile(name))
	if err != nil {
		return nil, err
	}
	in := ""
	for line := range strings.Lines(string(data)) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			in = line
		}
		if k, v, ok := strings.Cut(line, "="); ok && in == "["+section+"]" && strings.EqualFold(strings.TrimSpace(k), key) {
			return strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }), nil
		}
	}
	return nil, nil
}

// saveProfile changes a device's profile, and the copy in PROFILE_HOME while that still said the same.
func (c *Call) saveProfile(name, text string) error {
	path := c.profile(name)
	if !regular(path) {
		return die("refusing %s: not a plain file", path)
	}
	old := readText(path)
	if err := writeOver(path, text); err != nil {
		return err
	}
	if home := c.homeCopies(); home != "" {
		if copied := filepath.Join(home, name+".conf"); regular(copied) && readText(copied) == old {
			return writeOver(copied, text)
		}
	}
	return nil
}
