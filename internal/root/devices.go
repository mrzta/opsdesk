package root

// Devices: added, switched, removed; their profiles and keys; and WireGuard itself, checked after a restart.

import (
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

var deviceCommands = map[string]command{
	"add":                {(*Call).cmdAdd, true},
	"on":                 {func(c *Call, args []string) error { return c.turn(args, true) }, true},
	"off":                {func(c *Call, args []string) error { return c.turn(args, false) }, true},
	"remove":             {(*Call).cmdRemove, true},
	"conf":               {run: (*Call).cmdConf},
	"client-settings":    {run: (*Call).cmdClientSettings},
	"client-key":         {(*Call).cmdKey, true},
	"client-key-used":    {(*Call).cmdKeyUsed, true},
	"client-key-prepare": {(*Call).cmdKeyPrepare, true},
	"client-key-confirm": {(*Call).cmdKeyConfirm, true},
	"info":               {run: (*Call).cmdInfo},
	"status":             {run: (*Call).cmdStatus},
}

var (
	networksRe   = regexp.MustCompile(`^[0-9a-fA-F.:/, ]+$`)
	endpointRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]*:[0-9]{1,5}$`)
	publicHostRe = regexp.MustCompile(`^[A-Za-z0-9.:\[\]-]+$`)
	addressesRe  = regexp.MustCompile(`(?m)^(?:#\[disabled\] )?(?:AllowedIPs|Address)\s*=\s*(.+)$`)
	privateKeyRe = regexp.MustCompile(`(?m)^PrivateKey\s*=\s*(\S+)`)
)

// profileDefaults is what new profiles say. "full": everything goes through the VPN. "split": only the VPN itself,
// for a device on this server's own network. Its values go into files, so only plain ones are fine.
func (c *Call) profileDefaults() (map[string]string, error) {
	port := cmp.Or(c.server["PORT"], "51820")
	d := map[string]string{
		"iface": c.iface, "vpn_subnet": c.server["SUBNET"],
		"split_allowed":   cmp.Or(os.Getenv("OPSDESK_VPN_SPLIT_ALLOWED"), c.server["SUBNET"]),
		"split_endpoint":  cmp.Or(os.Getenv("OPSDESK_VPN_SPLIT_ENDPOINT"), c.lanAddress()+":"+port),
		"split_keepalive": cmp.Or(os.Getenv("OPSDESK_VPN_SPLIT_KEEPALIVE"), "25"),
		"full_endpoint":   c.server["HOST"] + ":" + port,
		"full_allowed":    c.server["CLIENT_ALLOWED_IPS"],
	}
	switch {
	case !networksRe.MatchString(d["split_allowed"]):
		return d, die("bad split AllowedIPs setting")
	case !endpointRe.MatchString(d["split_endpoint"]):
		return d, die("bad split Endpoint; set OPSDESK_VPN_SPLIT_ENDPOINT in the container environment")
	case !digitsRe.MatchString(d["split_keepalive"]):
		return d, die("bad OPSDESK_VPN_SPLIT_KEEPALIVE")
	}
	return d, nil
}

func (c *Call) cmdInfo([]string) error {
	d, err := c.profileDefaults()
	if err != nil {
		return err
	}
	return c.answer(d)
}

// newProfile is what a new device gets. tunnel: full or split.
func (c *Call) newProfile(tunnel string, defaults map[string]string, priv, psk, server string, ip netip.Addr) (string, error) {
	if !publicHostRe.MatchString(c.server["HOST"]) {
		return "", die("the server's public address is not configured")
	}
	address := fmt.Sprintf("%s/%d", ip, c.vpn().Bits())
	if ip6 := c.ip6(ip); ip6 != "" {
		_, bits, _ := strings.Cut(c.server["SUBNET6"], "/")
		address += "," + ip6 + "/" + bits
	}
	dns := strings.Trim(c.server["DNS1"]+", "+c.server["DNS2"], ", ")
	mtu, keepalive := c.server["MTU"], c.server["KEEPALIVE"]
	if tunnel == "split" { // it keeps its own DNS
		dns, keepalive = "", defaults["split_keepalive"]
	}
	if mtu == "1420" || !digitsRe.MatchString(mtu) {
		mtu = ""
	}
	if !digitsRe.MatchString(keepalive) {
		keepalive = ""
	}
	text := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = %s\n\n[Peer]\nPublicKey = %s\nPresharedKey = %s\n", priv, address, server, psk)
	if priv == "" { // the device has it
		text = setLine(text, "Interface", "PrivateKey", "")
	}
	for _, line := range [][3]string{
		{"Interface", "MTU", mtu},
		{"Interface", "DNS", dns},
		{"Peer", "Endpoint", defaults[tunnel+"_endpoint"]},
		{"Peer", "AllowedIPs", cmp.Or(defaults[tunnel+"_allowed"], "0.0.0.0/0, ::0/0")},
		{"Peer", "PersistentKeepalive", keepalive},
	} {
		text = setLine(text, line[0], line[1], line[2])
	}
	return text, nil
}

// deviceFiles is everywhere a device is written down: the two lists, then its own files. The last one, copied, is the
// profile in PROFILE_HOME, or "" when there is no such folder.
func (c *Call) deviceFiles(name string) (files []string, copied string) {
	files = []string{
		c.wgConf(), c.clientsFile(), c.profile(name), c.keyFile(name, "priv"), c.keyFile(name, "pub"), c.keyFile(name, "psk"),
		c.keyFile(name, "was"),
	}
	if home := c.homeCopies(); home != "" {
		copied = filepath.Join(home, name+".conf")
		files = append(files, copied)
	}
	return files, copied
}

// changeWireGuard writes files and loads them into the interface: all of it, or nothing.
func (c *Call) changeWireGuard(files []string, write func() error) error {
	return c.allOrNothing(files, func() error {
		if err := write(); err != nil {
			return err
		}
		return c.syncWireGuard()
	})
}

// ok ends a command that has nothing more to say.
func (c *Call) ok(err error) error {
	if err != nil {
		return err
	}
	return c.answer(map[string]bool{"ok": true})
}

// lists are the devices, and the texts of <iface>.conf and clients.txt.
func (c *Call) lists() (all []device, conf, listed string, err error) {
	all, err1 := c.devices()
	a, err2 := os.ReadFile(c.wgConf())
	b, err3 := os.ReadFile(c.clientsFile())
	return all, string(a), string(b), cmp.Or(err1, err2, err3)
}

// block is where a device's lines in <iface>.conf begin and end.
func (c *Call) block(conf, name string) (from, to int, err error) {
	n := regexp.QuoteMeta(name)
	at := regexp.MustCompile(`(?m)^(?:#\[disabled\] )?### begin ` + n + ` ###\n(?:.*\n)*?(?:#\[disabled\] )?### end ` + n +
		` ###(?:\n|\z)`).FindStringIndex(conf)
	if at == nil {
		return 0, 0, die("%s has no entry in %s", name, c.wgConf())
	}
	return at[0], at[1], nil
}

// asPrefix reads an address with or without the size of its network.
func asPrefix(text string) (netip.Prefix, error) {
	if strings.Contains(text, "/") {
		return netip.ParsePrefix(text)
	}
	a, err := netip.ParseAddr(text)
	return netip.PrefixFrom(a, a.BitLen()), err
}

// freeAddress is the first address in the VPN that no device has, and none tries with a new key.
func (c *Call) freeAddress(conf string, all []device, trying map[string]newKey) (netip.Addr, error) {
	vpn := c.vpn()
	if !vpn.IsValid() {
		return netip.Addr{}, die("the VPN subnet is not configured")
	}
	used := map[string]bool{}
	for _, d := range all {
		used[d.IP] = true
	}
	for _, k := range trying {
		used[k.IP] = true
	}
	for _, m := range addressesRe.FindAllStringSubmatch(conf, -1) {
		for item := range strings.SplitSeq(m[1], ",") {
			if p, err := asPrefix(strings.TrimSpace(item)); err == nil {
				used[p.Addr().String()] = true
			}
		}
	}
	for ip := vpn.Addr().Next().Next(); vpn.Contains(ip) && vpn.Contains(ip.Next()); ip = ip.Next() {
		if !used[ip.String()] {
			return ip, nil
		}
	}
	return netip.Addr{}, die("no free address left in %s", vpn)
}

func (c *Call) serverKey(conf string) (string, error) {
	if key := strings.TrimSpace(readText(c.keyFile("server", "pub"))); keyRe.MatchString(key) {
		return key, nil
	}
	m := privateKeyRe.FindStringSubmatch(conf)
	if m == nil {
		return "", fmt.Errorf("the server's key is missing from %s", c.wgConf())
	}
	return c.key("pubkey", m[1]+"\n")
}

// keysFolder is made before the first key is written: nobody else looks into it.
func (c *Call) keysFolder() error { return os.MkdirAll(filepath.Join(c.WG, "keys"), 0o700) }

// addLines adds to a text whose last line may lack its end.
func addLines(text, format string, args ...any) string {
	if text != "" && !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	return text + fmt.Sprintf(format, args...)
}

// cmdAdd makes a device: NAME PROFILE [PUBKEY]. With a key of its own nothing here ever knows the private half.
func (c *Call) cmdAdd(args []string) error {
	if len(args) == 0 || !validName(args[0]) {
		return die("invalid client name")
	}
	name := args[0]
	if name == "map" || name == "proxmox" {
		return die("%s is the name of a page under Devices: choose another", name)
	}
	if len(args) < 2 || args[1] != "full" && args[1] != "split" {
		return die("profile must be full or split")
	}
	own := ""
	if len(args) > 2 {
		if own = args[2]; len(args) > 3 || !publicKeyRe.MatchString(own) {
			return die("that is not a WireGuard public key")
		}
	}
	all, conf, listed, err := c.lists()
	if err != nil {
		return err
	}
	if own != "" {
		if err := c.unusedKey(own, conf, all, c.newKeys(), c.nextKeys()); err != nil {
			return err
		}
	}
	if slices.ContainsFunc(all, func(d device) bool { return d.Name == name }) || exists(c.profile(name)) {
		return die("client already exists")
	}
	if _, node := c.loadNet().Links[name]; node {
		return die("an exit node already has that name")
	}
	defaults, err := c.profileDefaults()
	if err != nil && args[1] == "split" {
		return err
	}
	ip, err := c.freeAddress(conf, all, c.newKeys())
	if err != nil {
		return err
	}
	files, copied := c.deviceFiles(name)
	return c.ok(c.changeWireGuard(files, func() error {
		priv, pub, err1 := "", own, error(nil)
		if own == "" {
			priv, err1 = c.key("genkey", "")
		}
		psk, err2 := c.key("genpsk", "")
		var err3 error
		if own == "" {
			pub, err3 = c.key("pubkey", priv+"\n")
		}
		server, err4 := c.serverKey(conf)
		profile, err5 := c.newProfile(args[1], defaults, priv, psk, server, ip)
		if err := cmp.Or(err1, err2, err3, err4, err5); err != nil {
			return err
		}
		allowed := ip.String() + "/32"
		if ip6 := c.ip6(ip); ip6 != "" {
			allowed += "," + ip6 + "/128"
		}
		return errors.Join(
			c.keysFolder(),
			c.privateKey(name, priv),
			removeFile(c.keyFile(name, "was")),
			writeNew(c.keyFile(name, "pub"), pub+"\n", 0o600),
			writeNew(c.keyFile(name, "psk"), psk+"\n", 0o600),
			writeNew(c.profile(name), profile, 0o600),
			newCopy(copied, profile),
			writeOver(c.wgConf(), addLines(conf, "### begin %s ###\n[Peer]\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = %s\n### end %s ###\n",
				name, pub, psk, allowed, name)),
			writeOver(c.clientsFile(), addLines(listed, "%s %s %d %d\n", name, pub, time.Now().Unix(), ipNumber(ip))),
		)
	}))
}

// privateKey keeps the private key of a device that did not make its own.
func (c *Call) privateKey(name, priv string) error {
	if priv == "" {
		return removeFile(c.keyFile(name, "priv")) // of an earlier device with this name
	}
	return writeNew(c.keyFile(name, "priv"), priv+"\n", 0o600)
}

// newCopy gives a profile to the user whose folder it goes to.
func newCopy(path, profile string) error {
	if path == "" {
		return nil
	}
	folder, err := os.Stat(filepath.Dir(path))
	if err != nil {
		return err
	}
	return replace(path, profile, func(tmp string) error { return errors.Join(chownLike(tmp, folder), os.Chmod(tmp, 0o640)) })
}

// turn switches a device on or off.
func (c *Call) turn(args []string, on bool) error {
	d, err := c.named(args)
	if err != nil {
		return err
	}
	_, conf, _, err := c.lists()
	if err != nil {
		return err
	}
	from, to, err := c.block(conf, d.Name)
	if err != nil {
		return err
	}
	block := strings.ReplaceAll("\n"+strings.TrimSuffix(conf[from:to], "\n"), "\n"+disabled, "\n")
	if !on {
		block = strings.ReplaceAll(block, "\n", "\n"+disabled)
	}
	if changed := conf[:from] + block[1:] + "\n" + conf[to:]; changed != conf {
		tried := false
		err = c.changeWireGuard([]string{c.wgConf(), c.nextKeysFile(), c.newKeysFile()}, func() (err error) {
			if !on { // switched on again, it has the key that it had
				tried, err = c.noNewKey(d.Name)
			}
			return errors.Join(err, writeOver(c.wgConf(), changed))
		})
		st := c.loadNet()
		if err == nil && (st.Outside[d.Name] != "" || tried && len(st.Exits)+len(st.Reach) > 0) { // its address at its exit comes and goes with its rules
			err = c.applyNetwork(st)
		}
	}
	return c.ok(err)
}

func (c *Call) cmdRemove(args []string) error {
	d, err := c.named(args)
	if err != nil {
		return err
	}
	_, conf, listed, err := c.lists()
	if err != nil {
		return err
	}
	from, to, _ := c.block(conf, d.Name) // it may have none
	files, _ := c.deviceFiles(d.Name)
	tried := false
	err = c.changeWireGuard(append(slices.Clone(files), c.nextKeysFile(), c.newKeysFile()), func() error {
		others := slices.DeleteFunc(strings.SplitAfter(listed, "\n"), func(line string) bool {
			f := strings.Fields(line)
			return len(f) > 0 && f[0] == d.Name
		})
		var err error
		tried, err = c.noNewKey(d.Name)
		err = errors.Join(err, writeOver(c.clientsFile(), strings.Join(others, "")), writeOver(c.wgConf(), conf[:from]+conf[to:]))
		for _, path := range files[2:] {
			err = errors.Join(err, removeFile(path))
		}
		return err
	})
	if err != nil {
		return err
	}
	// A later device with this name or address must not get this one's exit, nor the networks that it could reach.
	st, reached := c.loadNet(), false
	_, node := st.Links[d.Name]
	_, out := st.Exits[d.Name]
	for _, l := range st.Links {
		if slices.Contains(l.For, d.Name) {
			l.For, reached = slices.DeleteFunc(l.For, func(name string) bool { return name == d.Name }), true
		}
	}
	reached = st.noLonger(d.Name) || reached
	if node || out || reached {
		delete(st.Links, d.Name)
		delete(st.Exits, d.Name)
		delete(st.Outside, d.Name)
		for _, list := range []*[]string{&st.ExitHome, &st.Direct} {
			*list = slices.DeleteFunc(*list, func(name string) bool { return name == d.Name })
		}
		if err = c.saveNet(st); err == nil {
			err = c.applyNetwork(st)
		}
	} else if tried && len(st.Exits)+len(st.Reach) > 0 {
		err = c.applyNetwork(st)
	}
	return c.ok(err)
}

func (c *Call) cmdConf(args []string) error {
	d, err := c.named(args)
	if err != nil {
		return err
	}
	if st, err := os.Lstat(c.profile(d.Name)); err == nil && st.Mode()&fs.ModeSymlink != 0 {
		return die("refusing symlink")
	}
	text, err := os.ReadFile(c.profile(d.Name))
	c.out.Write(text)
	return err
}

// ---- WireGuard itself

// enabledKeys are the public keys of the devices that are on; nil when the lists cannot be read.
func (c *Call) enabledKeys() []string {
	all, err := c.devices()
	if err != nil {
		return nil
	}
	keys := []string{}
	for _, d := range all {
		if d.Enabled {
			keys = append(keys, d.Pubkey)
		}
	}
	return keys
}

// health is what the interface does now. What is not known is null.
func (c *Call) health() map[string]any {
	port, peers, _ := c.dump()
	for _, k := range c.nextKeys() { // no device is missing because its next key is here as well
		peers = slices.DeleteFunc(peers, func(p peer) bool { return p.Pubkey == k.Pub })
	}
	st := map[string]any{"unit": "wg-quick@" + c.iface, "port": nil, "peer_count": len(peers), "expected_peers": nil}
	if port > 0 {
		st["port"] = port
	}
	if keys := c.enabledKeys(); keys != nil {
		st["expected_peers"] = len(keys)
	}
	return st
}

func (c *Call) cmdStatus([]string) error {
	st := c.health()
	st["interface"], st["active"], st["configured_port"], st["since"], st["ip_forward"] = "down", "inactive", nil, nil, nil
	if c.wireGuardUp() {
		st["interface"], st["active"] = "up", "active"
	}
	if port := atoi(c.server["PORT"]); port > 0 {
		st["configured_port"] = port
	}
	since := strings.TrimSpace(readText(c.sinceFile()))
	if t, err := time.ParseInLocation("Mon 2006-01-02 15:04:05 MST", since, time.Local); err == nil {
		st["since"] = t.Unix()
	}
	if on, err := os.ReadFile(filepath.Join(c.Sys, "net", "ipv4", "ip_forward")); err == nil {
		st["ip_forward"] = strings.TrimSpace(string(on)) == "1"
	}
	return c.answer(st)
}

// missing says what a restarted interface still lacks, or "" when it is back: on its port, with every device
// that is on.
func (c *Call) missing(keys []string) string {
	port, peers, r := c.dump()
	if r.code != 0 {
		return fmt.Sprintf("the %s interface did not come back", c.iface)
	}
	if want := atoi(c.server["PORT"]); want > 0 && port != want {
		return fmt.Sprintf("listening port is %d, expected %d", port, want)
	}
	back := 0
	for _, key := range keys {
		if slices.ContainsFunc(peers, func(p peer) bool { return p.Pubkey == key }) {
			back++
		}
	}
	if back < len(keys) {
		return fmt.Sprintf("only %d of %d enabled peers came back", back, len(keys))
	}
	return ""
}

// restartWireGuard restarts the interface and waits until its port and every device are back.
func (c *Call) restartWireGuard() error {
	keys := c.enabledKeys()
	c.hold() // until applyNetwork is through
	err := c.stopWireGuard()
	if err == nil {
		err = c.startWireGuard()
	}
	if err != nil {
		_, why, _ := strings.Cut(err.Error(), ": ") // without "WireGuard did not start"
		return die("restart failed: %s", why)
	}
	lacks := c.missing(keys)
	for end := time.Now().Add(c.Verify); lacks != "" && time.Now().Before(end); lacks = c.missing(keys) {
		time.Sleep(250 * time.Millisecond)
	}
	if lacks != "" {
		return die("restart finished but WireGuard is not verified: %s", lacks)
	}
	return nil
}
