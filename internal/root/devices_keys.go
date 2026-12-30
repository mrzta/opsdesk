package root

// A PC that makes its own key hands in the public half. The new key first works next to the old one, on a spare
// address; only what arrives from that address can make it the device's key. Until then it is in a file of its own,
// never in <iface>.conf, so a restart also ends what was not confirmed.

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	tryKeySecs  = 600
	keepKeySecs = 60 // a confirmed key keeps the spare address this long, so that the answer still arrives
	tryKeysMost = 20
)

var publicKeyRe = regexp.MustCompile(`^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$`)

type newKey struct {
	Pub   string `json:"pub"`
	PSK   string `json:"psk"`
	IP    string `json:"ip"`
	Until int64  `json:"until"`
	Old   string `json:"old"`
}

func (h *Helper) newKeysFile() string { return filepath.Join(h.WG, "opsdesk-new-keys.json") }

func (h *Helper) saveNewKeys(keys map[string]newKey) error {
	return writeJSON(h.newKeysFile(), keys, 0o600)
}

// newKeys are the keys that still count, by device: in time, and for a device that is on and is still the same one.
func (c *Call) newKeys() map[string]newKey {
	saved, out := map[string]newKey{}, map[string]newKey{}
	if !readJSON(c.newKeysFile(), &saved) {
		return out
	}
	all, _ := c.devices() // without them no key counts
	for _, d := range all {
		if k, ok := saved[d.Name]; ok && k.Until > time.Now().Unix() && d.Enabled && (d.Pubkey == k.Old || d.Pubkey == k.Pub) {
			out[d.Name] = k
		}
	}
	return out
}

// withNewKeys adds the keys that are being tried to a configuration for "wg syncconf".
func (c *Call) withNewKeys(conf string) string {
	keys := c.newKeys()
	for _, name := range slices.Sorted(maps.Keys(keys)) {
		k := keys[name]
		confirmed := regexp.MustCompile(`(?m)^PublicKey\s*=\s*` + regexp.QuoteMeta(k.Pub) +
			`\n(?:(?:[^\[\n].*)?\n)*?AllowedIPs\s*=\s*.+`).FindStringIndex(conf)
		if confirmed != nil {
			conf = conf[:confirmed[1]] + ", " + k.IP + "/32" + conf[confirmed[1]:]
		} else {
			conf = strings.TrimRight(conf, "\n") +
				fmt.Sprintf("\n\n[Peer]\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = %s/32\n", k.Pub, k.PSK, k.IP)
		}
	}
	return conf
}

// endNewKeys ends the new keys that nobody confirmed in time.
func (c *Call) endNewKeys() error {
	saved, valid := map[string]newKey{}, c.newKeys()
	if !readJSON(c.newKeysFile(), &saved) || len(saved) == len(valid) {
		return nil
	}
	if err := c.saveNewKeys(valid); err != nil {
		return err
	}
	err := c.syncWireGuard()
	if st := c.loadNet(); len(st.Exits)+len(st.Reach) > 0 { // their addresses are free again
		err = cmp.Or(err, c.applyNetwork(st))
	}
	return err
}

// readable keeps the items that can be read, in their usual spelling. DNS may also hold a search domain.
func readable[T fmt.Stringer](items []string, read func(string) (T, error)) []string {
	out := []string{}
	for _, item := range items {
		if v, err := read(item); err == nil {
			out = append(out, v.String())
		}
	}
	return out
}

// deviceSettings is a device's profile as checked fields, without keys of its own.
func (c *Call) deviceSettings(name string) (map[string]any, error) {
	var failed error
	list := func(section, key string) []string {
		items, err := c.profileList(name, section, key)
		failed = cmp.Or(failed, err)
		return items
	}
	first := func(section, key string) string { return append(list(section, key), "")[0] }
	mtu, keepalive := atoi(first("Interface", "MTU")), atoi(first("Peer", "PersistentKeepalive"))
	if mtu < 1280 || mtu > 1500 {
		mtu = 0
	}
	if keepalive < 0 || keepalive > 65535 {
		keepalive = 0
	}
	found := map[string]any{
		"addresses": readable(list("Interface", "Address"), asPrefix),
		"dns":       readable(list("Interface", "DNS"), netip.ParseAddr),
		"mtu":       mtu,
		"keepalive": keepalive,
		"allowed": readable(list("Peer", "AllowedIPs"), func(text string) (netip.Prefix, error) {
			p, err := asPrefix(text)
			return p.Masked(), err
		}),
		"server": map[string]string{"endpoint": first("Peer", "Endpoint"), "public_key": first("Peer", "PublicKey")},
	}
	return found, failed
}

func (c *Call) cmdClientSettings(args []string) error {
	d, err := c.named(args)
	if err != nil {
		return err
	}
	found, err := c.deviceSettings(d.Name)
	if err != nil {
		return err
	}
	return c.answer(found)
}

// deviceAndKey checks NAME PUBKEY and what else comes with them: count arguments in all.
func (c *Call) deviceAndKey(args []string, count int) (device, error) {
	if len(args) == 0 || !validName(args[0]) {
		return device{}, die("invalid client name")
	}
	if len(args) != count || !publicKeyRe.MatchString(args[1]) {
		return device{}, die("that is not a WireGuard public key")
	}
	d, err := c.device(args[0])
	if err == nil && !d.Enabled {
		err = die("%s is switched off", d.Name)
	}
	return d, err
}

func keyTaken(pub, server string, all []device, keys map[string]newKey) bool {
	taken := pub == server || slices.ContainsFunc(all, func(d device) bool { return d.Pubkey == pub })
	for _, k := range keys {
		taken = taken || k.Pub == pub
	}
	return taken
}

// unusedKey refuses a key that something here has already.
func (c *Call) unusedKey(pub, conf string, all []device) error {
	server, err := c.serverKey(conf)
	if err == nil && keyTaken(pub, server, all, c.newKeys()) {
		err = die("that key is already in use")
	}
	return err
}

// cmdKey gives a device another key at once: NAME PUBKEY. For whoever just proved who they are, with the password or a one-time link: they would
// otherwise be handed the private key of the device. The answer is its profile.
func (c *Call) cmdKey(args []string) error {
	d, err := c.deviceAndKey(args, 2)
	if err != nil {
		return err
	}
	pub := args[1]
	all, conf, listed, err := c.lists()
	if err == nil {
		err = c.unusedKey(pub, conf, all)
	}
	if err != nil {
		return err
	}
	psk, err := c.key("genpsk", "")
	if err != nil {
		return die("nothing was changed: %s", err)
	}
	files, write, err := c.takeKey(d.Name, pub, psk, conf, listed)
	if err == nil {
		err = c.changeWireGuard(files, write)
	}
	if err != nil {
		return err
	}
	return c.cmdConf(args[:1])
}

// takeKey makes pub the only key of a device: which files that changes, and how.
func (c *Call) takeKey(name, pub, psk, conf, listed string) (files []string, write func() error, err error) {
	from, to, err := c.block(conf, name)
	if err != nil {
		return nil, nil, err
	}
	old, err := os.ReadFile(c.profile(name))
	if err != nil {
		return nil, nil, err
	}
	block := setLine(setLine(conf[from:to], "Peer", "PublicKey", pub), "Peer", "PresharedKey", psk)
	profile := setLine(setLine(string(old), "Interface", "PrivateKey", ""), "Peer", "PresharedKey", psk)
	files, copied := c.deviceFiles(name)
	return files, func() error {
		err := errors.Join(
			writeOver(c.wgConf(), conf[:from]+block+conf[to:]),
			writeOver(c.clientsFile(), regexp.MustCompile(`(?m)^`+regexp.QuoteMeta(name)+` \S+`).ReplaceAllLiteralString(listed, name+" "+pub)),
			writeOver(c.profile(name), profile),
			c.keysFolder(),
			writeNew(c.keyFile(name, "pub"), pub+"\n", 0o600),
			writeNew(c.keyFile(name, "psk"), psk+"\n", 0o600),
			removeFile(c.keyFile(name, "priv")),
		)
		if regular(copied) { // also one that was edited: its private key is of no use any more
			err = errors.Join(err, writeOver(copied, profile))
		}
		return err
	}, nil
}

// cmdKeyPrepare lets a device's new key in on a spare address for ten minutes: NAME PUBKEY.
func (c *Call) cmdKeyPrepare(args []string) error {
	d, err := c.deviceAndKey(args, 2)
	if err != nil {
		return err
	}
	all, conf, _, err1 := c.lists()
	server, err2 := c.serverKey(conf)
	found, err3 := c.deviceSettings(d.Name)
	if err := cmp.Or(err1, err2, err3); err != nil {
		return err
	}
	pub, keys := args[1], c.newKeys()
	delete(keys, d.Name) // an earlier try ends, and its address is free again
	if keyTaken(pub, server, all, keys) {
		return die("that key is already in use")
	}
	if len(keys) >= tryKeysMost {
		return die("too many devices are changing their key; try again in ten minutes")
	}
	err = c.changeWireGuard([]string{c.newKeysFile()}, func() error {
		ip, err := c.freeAddress(conf, all, keys)
		if err != nil {
			return err
		}
		psk, err := c.key("genpsk", "")
		if err != nil {
			return err
		}
		found["final"], found["addresses"], found["preshared_key"] = found["addresses"], []string{ip.String() + "/32"}, psk
		keys[d.Name] = newKey{pub, psk, ip.String(), time.Now().Unix() + tryKeySecs, d.Pubkey}
		if err := c.saveNewKeys(keys); err != nil {
			return err
		}
		if st := c.loadNet(); st.Exits[d.Name] != "" || len(st.Reach) > 0 { // its rules are there before the key is let in
			return c.applyNetwork(st)
		}
		return nil
	})
	if err != nil {
		return err
	}
	return c.answer(found)
}

// cmdKeyConfirm makes the new key the device's key and ends the old one: NAME PUBKEY SOURCE. SOURCE is where the
// request came from: only the spare address proves that the new tunnel works.
func (c *Call) cmdKeyConfirm(args []string) error {
	d, err := c.deviceAndKey(args, 3)
	if err != nil {
		return err
	}
	pub, keys, name := args[1], c.newKeys(), d.Name
	k, waits := keys[name]
	if !waits || k.Pub != pub {
		return die("that key is not waiting; start again")
	}
	if args[2] != k.IP {
		return die("the confirmation did not come through the new connection")
	}
	done := map[string]any{"ok": true, "old": k.Old}
	if d.Pubkey == pub { // the first answer was lost
		return c.answer(done)
	}
	_, conf, listed, err := c.lists()
	if err != nil {
		return err
	}
	files, write, err := c.takeKey(name, pub, k.PSK, conf, listed)
	if err != nil {
		return err
	}
	k.Until = time.Now().Unix() + keepKeySecs
	keys[name] = k
	err = c.changeWireGuard(append(files, c.newKeysFile()), func() error { return errors.Join(write(), c.saveNewKeys(keys)) })
	if err != nil {
		return err
	}
	return c.answer(done)
}
