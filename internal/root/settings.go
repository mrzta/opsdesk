package root

import (
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// server.conf: this WireGuard server's settings, as KEY=value lines in this order.
var serverKeys = []string{
	"INTERFACE",          // wg0
	"PORT",               // the UDP port WireGuard listens on
	"HOST",               // the public name or address devices connect to
	"SUBNET",             // the VPN, 10.8.0.0/24; the server is its first address
	"SUBNET6",            // the VPN's IPv6 network (/64), or empty: IPv4 only
	"LAN_INTERFACE",      // the way out to the LAN and the internet
	"MTU",                //
	"DNS1",               // what new full-tunnel devices use
	"DNS2",               //
	"KEEPALIVE",          // seconds, or empty: none
	"CLIENT_ALLOWED_IPS", // what a full-tunnel device sends through the VPN
	"PROFILE_HOME",       // profiles are also copied to <this>/configs; empty: no copy
}

var (
	ifaceRe   = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`)
	cardRe    = regexp.MustCompile(`^[a-zA-Z0-9_.@-]{1,15}$`)
	valueRe   = regexp.MustCompile(`^[A-Za-z0-9 .,:/_@+\[\]-]*$`)
	keyRe     = regexp.MustCompile(`^[A-Za-z0-9+/]{43}=$`)
	nameRe    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,14}$`)
	digitsRe  = regexp.MustCompile(`^[0-9]+$`)
	homeDirRe = regexp.MustCompile(`^/[A-Za-z0-9._/-]{1,200}$`)
)

func (h *Helper) serverConf() string { return filepath.Join(h.Etc, "server.conf") }
func (h *Helper) configs() string    { return filepath.Join(h.WG, "configs") }

// Settings are server.conf's; empty before there is a VPN.
func (h *Helper) Settings() map[string]string { return readKV(h.serverConf()) }

// configured: there is a VPN on this server.
func (c *Call) configured() bool { return len(c.server) > 0 && exists(c.wgConf()) }

// saveServer changes some settings. The file before it stays as server.conf.bak, whose name it returns.
func (c *Call) saveServer(changes map[string]string) (backup string, err error) {
	values := readKV(c.serverConf())
	lines := []string{"# OpsDesk VPN: this WireGuard server's settings. After an edit: docker compose restart opsdesk"}
	for k, v := range changes {
		values[k] = v
	}
	for _, k := range serverKeys {
		v := values[k]
		if !valueRe.MatchString(v) {
			return "", die("bad %s in the server settings", k)
		}
		if strings.Contains(v, " ") {
			v = `"` + v + `"`
		}
		lines = append(lines, k+"="+v)
	}
	if old := readText(c.serverConf()); old != "" {
		if err := writeNew(c.serverConf()+".bak", old, 0o644); err != nil {
			return "", err
		}
		backup = "server.conf.bak"
	}
	if err := writeNew(c.serverConf(), strings.Join(lines, "\n")+"\n", 0o644); err != nil {
		return "", err
	}
	return backup, c.load()
}

// hostAddress is the server's own address and network when the container has a network of its own (HOST_IP for
// Docker: 192.168.1.10, or with a prefix; /24 without one). Not valid when it sees the server's network itself.
func hostAddress() netip.Prefix {
	text := strings.TrimSpace(os.Getenv("OPSDESK_HOST_IP"))
	if text == "" {
		return netip.Prefix{}
	}
	if !strings.Contains(text, "/") {
		text += "/24"
	}
	p, err := netip.ParsePrefix(text)
	if err != nil || !p.Addr().Is4() {
		log.Printf("HOST_IP is not an IPv4 address: %s", quoted(text))
		return netip.Prefix{}
	}
	return p
}

// publishedPort is the UDP port Docker passes on to WireGuard, or "" when it needs to pass none.
func publishedPort() string {
	port := strings.TrimSpace(os.Getenv("OPSDESK_PUBLISHED_PORT"))
	if !digitsRe.MatchString(port) || !hostAddress().IsValid() {
		return ""
	}
	return port
}

// lanCard is the network card that leads to the LAN and the internet, or "".
func (c *Call) lanCard() string {
	if card := c.server["LAN_INTERFACE"]; cardRe.MatchString(card) {
		return card
	}
	return ""
}

// cardAddress is the IPv4 address and prefix of a network card.
func (c *Call) cardAddress(card string) netip.Prefix {
	if host := hostAddress(); host.IsValid() && card != c.iface {
		return host
	}
	if !cardRe.MatchString(card) {
		return netip.Prefix{}
	}
	words := strings.Fields(c.run("ip", "-4", "-o", "addr", "show", "dev", card).out)
	if i := slices.Index(words, "inet"); i >= 0 && i+1 < len(words) {
		p, _ := netip.ParsePrefix(words[i+1])
		return p
	}
	return netip.Prefix{}
}

// lanAddress is this server's own address on its LAN, or "".
func (c *Call) lanAddress() string {
	if p := c.cardAddress(c.lanCard()); p.IsValid() {
		return p.Addr().String()
	}
	return ""
}

// privateLAN is the server's own private network, or "". A rented server's network is the internet: offering that
// as a LAN would route strangers' addresses into the VPN.
func (c *Call) privateLAN() string {
	p := c.cardAddress(c.lanCard()).Masked()
	if p.IsValid() && p.Addr().IsPrivate() && p.Bits() >= 8 && p.Bits() <= 30 {
		return p.String()
	}
	return ""
}

// vpn is the VPN's own network; not valid when there is none yet.
func (c *Call) vpn() netip.Prefix {
	p, err := netip.ParsePrefix(c.server["SUBNET"])
	if err != nil || !p.Addr().Is4() {
		return netip.Prefix{}
	}
	return p.Masked()
}

// vpnIP is this server's address in the VPN, or "".
func (c *Call) vpnIP() string {
	if p := c.vpn(); p.IsValid() {
		return p.Addr().Next().String()
	}
	return ""
}

// homeCopies is the folder that gets a copy of each profile, or "" when there is none.
func (c *Call) homeCopies() string {
	home := c.server["PROFILE_HOME"]
	if !homeDirRe.MatchString(home) || slices.Contains(strings.Split(home, "/"), "..") {
		return ""
	}
	if st, err := os.Lstat(home); err != nil || !st.IsDir() || !exists(filepath.Join(home, "configs")) {
		return ""
	}
	return filepath.Join(home, "configs")
}

func validName(name string) bool {
	return nameRe.MatchString(name) && !digitsRe.MatchString(name) && name != "server"
}

func validPort(text string) bool {
	return digitsRe.MatchString(text) && len(text) < 6 && atoi(text) > 0 && atoi(text) < 65536
}

// arguments reads k=v arguments, each at most once and only those allowed.
func arguments(args []string, allowed ...string) (map[string]string, error) {
	out := map[string]string{}
	for _, a := range args {
		k, v, ok := strings.Cut(a, "=")
		if _, twice := out[k]; !ok || twice || !slices.Contains(allowed, k) {
			return nil, die("bad argument %s", quoted(a))
		}
		out[k] = strings.TrimSpace(v)
	}
	return out, nil
}
