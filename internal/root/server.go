package root

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// This server: its first set-up, its settings, and settling on a new machine after a restore.

var serverCommands = map[string]command{
	"server-ready":    {run: (*Call).cmdServerReady},
	"server-settings": {run: (*Call).cmdServerSettings},
	"server-init":     {run: (*Call).cmdServerInit, changes: true},
	"server-save":     {run: (*Call).cmdServerSave, changes: true},
	"server-settle":   {run: (*Call).cmdServerSettle, changes: true},
	"app-restart":     {run: (*Call).cmdAppRestart},
	"secrets-seal":    {run: (*Call).cmdSecretsSeal, changes: true},
}

var (
	hostRe  = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
	routeRe = regexp.MustCompile(`\bdev (\S+)(?:.*\bsrc ([0-9.]+))?`)
	cardsRe = regexp.MustCompile(`(?m)^\d+: (\S+)\s+inet ([0-9.]+/\d+)`)
	tokenRe = regexp.MustCompile(`(?m)^CLOUDFLARE_DNS_API_TOKEN=["']?([^\s"']+)["']?\s*$`)
)

func (c *Call) cmdServerReady([]string) error {
	return c.answer(map[string]any{"configured": c.configured()})
}

// cmdServerSettings gives the settings, or what to propose when there is no VPN yet.
func (c *Call) cmdServerSettings([]string) error {
	ready, settings, cards := c.configured(), map[string]string{}, []card{}
	if ready {
		for _, k := range serverKeys {
			settings[strings.ToLower(k)] = c.server[k]
		}
	} else {
		cards = c.cards()
		lan, own := c.defaultRoute()
		if host := hostAddress(); host.IsValid() {
			own = host.Addr().String()
		}
		settings = map[string]string{
			"host": c.publicAddress(own), "port": cmp.Or(publishedPort(), "51820"),
			"subnet": pickSubnet(c.taken()), "lan_interface": lan,
		}
	}
	return c.answer(map[string]any{
		"configured": ready, "settings": settings, "interfaces": cards, "published_port": publishedPort(),
	})
}

type card struct {
	Name    string       `json:"name"`
	Network netip.Prefix `json:"network"`
}

// cards are the network cards that have an IPv4 address.
func (c *Call) cards() []card {
	out := []card{}
	for _, m := range cardsRe.FindAllStringSubmatch(c.run("ip", "-4", "-o", "addr", "show").out, -1) {
		if p, err := netip.ParsePrefix(m[2]); err == nil && m[1] != "lo" {
			out = append(out, card{m[1], p.Masked()})
		}
	}
	return out
}

func (c *Call) hasCard(name string) bool {
	return slices.ContainsFunc(c.cards(), func(o card) bool { return o.Name == name })
}

// defaultRoute is the card that leads to the internet, and this machine's address there.
func (c *Call) defaultRoute() (name, own string) {
	if m := routeRe.FindStringSubmatch(c.run("ip", "-4", "route", "get", "1.1.1.1").out); m != nil {
		return m[1], m[2]
	}
	return "", ""
}

// publicAddress is what devices can connect to: this machine's own address, or the router's when that is private.
func (c *Call) publicAddress(own string) string {
	a, err := netip.ParseAddr(own)
	if err != nil {
		return ""
	}
	if public(a) {
		return own
	}
	web := http.Client{Timeout: 6 * time.Second}
	r, err := web.Get(c.CheckIP)
	if err != nil {
		return ""
	}
	defer r.Body.Close()
	said, _ := io.ReadAll(io.LimitReader(r.Body, 64))
	if a, err = netip.ParseAddr(strings.TrimSpace(string(said))); err != nil || !a.Is4() {
		return ""
	}
	return a.String()
}

// taken are the networks this server is in already.
func (c *Call) taken() []netip.Prefix {
	var out []netip.Prefix
	for _, o := range c.cards() {
		out = append(out, o.Network)
	}
	if host := hostAddress(); host.IsValid() {
		out = append(out, host.Masked())
	}
	return out
}

// pickSubnet proposes a network for the VPN that hardly anybody has at home.
func pickSubnet(taken []netip.Prefix) string {
	for range 50 {
		first := netip.AddrFrom4([4]byte{10, byte(20 + rand.IntN(200)), byte(1 + rand.IntN(250)), 0}) //nolint:gosec // no secret
		if p := netip.PrefixFrom(first, 24); !slices.ContainsFunc(taken, p.Overlaps) {
			return p.String()
		}
	}
	return ""
}

// serverValues checks what a person filled in, and gives it as server.conf has it.
func serverValues(asked map[string]string) (map[string]string, error) {
	out := map[string]string{}
	for _, k := range [][2]string{
		{"host", "HOST"}, {"port", "PORT"}, {"mtu", "MTU"}, {"keepalive", "KEEPALIVE"}, {"allowed", "CLIENT_ALLOWED_IPS"},
	} {
		v, ok := asked[k[0]]
		if !ok {
			continue
		}
		n := -1
		if digitsRe.MatchString(v) {
			n = atoi(v)
		}
		switch k[0] {
		case "host":
			if !hostRe.MatchString(v) {
				return nil, die("The public address must be a name or an IPv4 address")
			}
		case "port":
			if !validPort(v) {
				return nil, die("The port must be 1-65535")
			}
			v = strconv.Itoa(n)
		case "mtu":
			if n < 1280 || n > 9000 {
				return nil, die("The MTU must be 1280-9000 (1420 is normal)")
			}
		case "keepalive":
			if v != "" && n < 0 || n > 3600 {
				return nil, die("Keepalive must be a number of seconds up to 3600, or empty for none")
			}
			if n == 0 {
				v = ""
			}
		case "allowed":
			nets := strings.Split(v, ",")
			for i, text := range nets {
				text = strings.TrimSpace(text)
				if a, err := netip.ParseAddr(text); err == nil && a.Zone() == "" {
					text = netip.PrefixFrom(a, a.BitLen()).String()
				}
				p, err := netip.ParsePrefix(text)
				if err != nil {
					return nil, die("Full-tunnel traffic must be networks separated by commas, such as 0.0.0.0/0, ::/0")
				}
				nets[i] = p.Masked().String()
			}
			v = strings.Join(nets, ", ")
		}
		out[k[1]] = v
	}
	return out, nil
}

// cmdServerInit makes this server's VPN: keys, wg0.conf, server.conf, and starts it. A failure leaves nothing behind.
func (c *Call) cmdServerInit(args []string) error {
	asked, err := arguments(args, "host", "lan", "port", "subnet")
	if err != nil {
		return err
	}
	for _, path := range []string{c.serverConf(), c.wgConf()} {
		if exists(path) {
			return die("This machine already has a WireGuard server (%s)", path)
		}
	}
	lan := asked["lan"]
	values, err := serverValues(map[string]string{
		"host": asked["host"], "port": cmp.Or(asked["port"], publishedPort(), "51820"),
	})
	if err != nil {
		return err
	}
	if !c.hasCard(lan) {
		return die("Choose the network interface that leads to the internet")
	}
	taken := c.taken()
	vpn, err := netip.ParsePrefix(cmp.Or(asked["subnet"], pickSubnet(taken)))
	if err != nil || vpn != vpn.Masked() || !vpn.Addr().Is4() {
		return die("The VPN network must look like 10.8.0.0/24")
	}
	if !privateNet(vpn) || vpn.Bits() < 16 || vpn.Bits() > 29 {
		return die("The VPN network must be a private one, from /16 to /29")
	}
	if i := slices.IndexFunc(taken, vpn.Overlaps); i >= 0 {
		return die("The VPN network overlaps %s, which this server already uses", taken[i])
	}
	address := vpn.Addr().Next().String()
	maps.Copy(values, map[string]string{
		"INTERFACE": c.iface, "SUBNET": vpn.String(), "LAN_INTERFACE": lan, "MTU": "1420", "DNS1": address,
		"KEEPALIVE": "25", "CLIENT_ALLOWED_IPS": "0.0.0.0/0, ::/0",
	})
	privFile, pubFile := c.keyFile("server", "priv"), c.keyFile("server", "pub")
	err = c.allOrNothing([]string{c.wgConf(), c.clientsFile(), privFile, pubFile, c.serverConf()}, func() error {
		err := errors.Join(os.MkdirAll(c.configs(), 0o700), os.MkdirAll(filepath.Dir(privFile), 0o700))
		key, pub := "", ""
		if err == nil {
			key, err = c.key("genkey", "")
		}
		if err == nil {
			pub, err = c.key("pubkey", key+"\n")
		}
		for path, text := range map[string]string{
			privFile: key + "\n", pubFile: pub + "\n", c.clientsFile(): "",
			c.wgConf(): fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = %s/%d\nMTU = 1420\nListenPort = %s\n",
				key, address, vpn.Bits(), values["PORT"]),
		} {
			if err == nil {
				err = writeNew(path, text, 0o600)
			}
		}
		if err == nil {
			_, err = c.saveServer(values)
		}
		if err == nil {
			if err = c.startWireGuard(); err != nil {
				_ = c.stopWireGuard()
			}
		}
		return err
	})
	if err != nil {
		return err
	}
	own := c.cardAddress(lan)
	return c.answer(map[string]any{
		"ok": true, "address": address, "port": atoi(values["PORT"]), "firewall_opened": false,
		"behind_router": !own.IsValid() || !public(own.Addr()),
	})
}

// movedProfile is a device's profile after the server's settings changed. What was chosen for this device, like
// another address to connect to, stays.
func (c *Call) movedProfile(name, text string, now map[string]string) string {
	of := func(key string) string {
		list, _ := c.profileList(name, "Peer", key)
		return strings.Join(list, "")
	}
	endpoint := of("Endpoint")
	if at := strings.LastIndex(endpoint, ":"); at > 0 {
		host, port := endpoint[:at], endpoint[at+1:]
		if host == c.server["HOST"] {
			host = now["HOST"]
		}
		if port == c.server["PORT"] {
			port = now["PORT"]
		}
		text = setLine(text, "Peer", "Endpoint", host+":"+port)
	}
	mtu := now["MTU"]
	if mtu == "1420" { // what WireGuard takes by itself
		mtu = ""
	}
	text = setLine(text, "Interface", "MTU", mtu)
	if of("PersistentKeepalive") == c.server["KEEPALIVE"] {
		text = setLine(text, "Peer", "PersistentKeepalive", now["KEEPALIVE"])
	}
	return text
}

// cmdServerSave changes settings: live, and in every device's profile.
func (c *Call) cmdServerSave(args []string) error {
	if !c.configured() {
		return die("There is no VPN on this server yet")
	}
	asked, err := arguments(args, "host", "port", "mtu", "keepalive", "allowed")
	if err != nil {
		return err
	}
	changes, err := serverValues(asked)
	if err != nil {
		return err
	}
	old, now := c.server, maps.Clone(c.server)
	now["MTU"] = cmp.Or(old["MTU"], "1420")
	maps.Copy(now, changes)
	all, err := c.devices()
	if err != nil {
		return err
	}
	paths, profiles := []string{c.wgConf(), c.serverConf()}, map[string]string{}
	for _, d := range all {
		text := readText(c.profile(d.Name))
		moved := c.movedProfile(d.Name, text, now)
		if text == "" || moved == text {
			continue
		}
		profiles[d.Name] = moved
		paths = append(paths, c.profile(d.Name))
		if home := c.homeCopies(); home != "" {
			paths = append(paths, filepath.Join(home, d.Name+".conf"))
		}
	}
	err = c.allOrNothing(paths, func() error {
		conf := setLine(readText(c.wgConf()), "Interface", "ListenPort", now["PORT"])
		err := writeOver(c.wgConf(), setLine(conf, "Interface", "MTU", now["MTU"]))
		for name, text := range profiles {
			if err == nil {
				err = c.saveProfile(name, text)
			}
		}
		if err == nil {
			_, err = c.saveServer(now)
		}
		if err == nil {
			err = c.syncWireGuard()
		}
		if err != nil || old["MTU"] == now["MTU"] || !c.wireGuardUp() {
			return err
		}
		// Last: putting the files back does not put this back.
		if r := c.run("ip", "link", "set", "dev", c.iface, "mtu", now["MTU"]); r.code != 0 {
			return fmt.Errorf("the MTU was refused: %s", r.why())
		}
		return nil
	})
	if err != nil {
		return err
	}
	return c.answer(map[string]any{"ok": true, "profiles_changed": without(slices.Collect(maps.Keys(profiles)), nil)})
}

// cmdServerSettle is for a backup that was restored on another machine, whose network card has another name.
func (c *Call) cmdServerSettle([]string) error {
	if !c.configured() {
		return die("There is no VPN on this server yet")
	}
	if !c.hasCard(c.server["LAN_INTERFACE"]) {
		lan, _ := c.defaultRoute()
		if lan == "" {
			return die("This server has no network connection to the internet")
		}
		if _, err := c.saveServer(map[string]string{"LAN_INTERFACE": lan}); err != nil {
			return err
		}
	}
	return c.answer(map[string]any{"ok": true})
}

// cmdAppRestart makes the web interface listen on a VPN address that did not exist when it started.
func (c *Call) cmdAppRestart([]string) error {
	c.restartSoon()
	return c.answer(map[string]any{"ok": true})
}

// cmdSecretsSeal encrypts the Cloudflare key of an older version, which kept it as plain text.
func (c *Call) cmdSecretsSeal([]string) error {
	const name = "cloudflare.token"
	path, sealed := filepath.Join(c.Etc, name), []string{}
	text := readText(path)
	if m := tokenRe.FindStringSubmatchIndex(text); m != nil && !strings.HasPrefix(text[m[2]:], "enc:") {
		value, err := c.seal(text[m[2]:m[3]], name)
		if err == nil {
			err = writeNew(path, text[:m[2]]+value+text[m[3]:], 0o600)
		}
		if err != nil {
			return err
		}
		sealed = append(sealed, name)
	}
	return c.answer(map[string]any{"sealed": sealed})
}
