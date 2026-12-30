package root

// Somebody signs in again on a device that has a key here already. Their app made a new one, which goes in beside the old. It has no address: so nothing
// passes with it, but WireGuard answers it. When it does, the app got its settings and reaches this server, and only then the new key takes the place of the old,
// at once. Until then the old one works, whatever becomes of the answer: it can get lost, the app can fail to connect, and its person can still say no.

import (
	"errors"
	"fmt"
	"log"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	nextKeyDays  = 30  // a phone can be signed in long before its VPN is switched on
	nextKeysMost = 200 // of all devices
	nextKeyBusy  = 2 * time.Minute
)

type nextKey struct {
	Pub string `json:"pub"`
	PSK string `json:"psk"`
	At  int64  `json:"at"`
	Old string `json:"old"`
}

// In a file of its own: a server from before this reads the other one.
func (h *Helper) nextKeysFile() string { return filepath.Join(h.WG, "opsdesk-next-keys.json") }

func (h *Helper) saveNextKeys(keys map[string]nextKey) error {
	return writeJSON(h.nextKeysFile(), keys, 0o600)
}

// nextKeys are the keys that still wait, by device: for one that is on and has the key that it had.
func (c *Call) nextKeys() map[string]nextKey {
	saved, out := map[string]nextKey{}, map[string]nextKey{}
	if !readJSON(c.nextKeysFile(), &saved) || len(saved) == 0 {
		return out
	}
	all, _ := c.devices() // without them no key counts
	for _, d := range all {
		if k, ok := saved[d.Name]; ok && d.Enabled && d.Pubkey == k.Old && time.Since(time.Unix(k.At, 0)) < nextKeyDays*24*time.Hour {
			out[d.Name] = k
		}
	}
	return out
}

// withNextKeys adds the keys that wait to a configuration for "wg syncconf".
func (c *Call) withNextKeys(conf string) string {
	keys := c.nextKeys()
	for _, name := range slices.Sorted(maps.Keys(keys)) {
		conf = strings.TrimRight(conf, "\n") + fmt.Sprintf("\n\n[Peer]\nPublicKey = %s\nPresharedKey = %s\n", keys[name].Pub, keys[name].PSK)
	}
	return conf
}

// endNextKeys forgets the keys that count no more.
func (c *Call) endNextKeys() error {
	saved, valid := map[string]nextKey{}, c.nextKeys()
	if !readJSON(c.nextKeysFile(), &saved) || len(saved) == len(valid) {
		return nil
	}
	if err := c.saveNextKeys(valid); err != nil {
		return err
	}
	return c.syncWireGuard()
}

// noNewKey ends the keys that a device would have got, in either way. tried is that one had a spare address, which has rules of its own.
func (c *Call) noNewKey(name string) (tried bool, err error) {
	next, trying := map[string]nextKey{}, map[string]newKey{}
	var err1, err2 error
	if readJSON(c.nextKeysFile(), &next) && next[name].Pub != "" {
		delete(next, name)
		err1 = c.saveNextKeys(next)
	}
	if readJSON(c.newKeysFile(), &trying) && trying[name].Pub != "" {
		delete(trying, name)
		tried, err2 = true, c.saveNewKeys(trying)
	}
	return tried, errors.Join(err1, err2)
}

// ownProfile is the profile of a device that makes its own key.
func ownProfile(profile, psk string) string {
	return setLine(setLine(profile, "Interface", "PrivateKey", ""), "Peer", "PresharedKey", psk)
}

// cmdKey lets the next key of a device in: NAME PUBKEY. The answer is the profile that goes with it.
func (c *Call) cmdKey(args []string) error {
	d, err := c.deviceAndKey(args, 2)
	if err != nil {
		return err
	}
	keys := c.nextKeys()
	delete(keys, d.Name) // an earlier one that was never used ends
	all, conf, _, err := c.lists()
	if err == nil {
		err = c.unusedKey(args[1], conf, all, c.newKeys(), keys)
	}
	if err != nil {
		return err
	}
	profile, err := os.ReadFile(c.profile(d.Name))
	if err != nil {
		return err
	}
	if len(keys) >= nextKeysMost {
		return die("too many devices are changing their key; try again later")
	}
	psk := ""
	err = c.changeWireGuard([]string{c.nextKeysFile()}, func() (err error) {
		if psk, err = c.key("genpsk", ""); err != nil {
			return err
		}
		keys[d.Name] = nextKey{Pub: args[1], PSK: psk, At: time.Now().Unix(), Old: d.Pubkey}
		return c.saveNextKeys(keys)
	})
	if err != nil {
		return err
	}
	c.out.WriteString(ownProfile(string(profile), psk))
	return nil
}

// cmdKeyUsed gives every device whose next key has connected that key as its only one.
func (c *Call) cmdKeyUsed([]string) error {
	keys := c.nextKeys()
	used, up := c.answered()
	var failed error
	if up && missing(keys, used) { // WireGuard was started by something else, and that reads only its own file
		if failed = c.syncWireGuard(); failed == nil {
			if used, _ = c.answered(); missing(keys, used) {
				failed = errors.New("WireGuard does not take the key that waits")
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(keys)) {
		k := keys[name]
		if !used[k.Pub] {
			continue
		}
		_, conf, listed, err := c.lists() // again for each: the one before changed them
		if err == nil {
			var files []string
			var write func() error
			if files, write, err = c.takeKey(name, k.Pub, k.PSK, conf, listed); err == nil {
				left := maps.Clone(keys)
				delete(left, name)
				if err = c.changeWireGuard(append(files, c.nextKeysFile()), func() error { return errors.Join(write(), c.saveNextKeys(left)) }); err == nil {
					keys = left
				}
			}
		}
		if err != nil {
			failed = errors.Join(failed, fmt.Errorf("%s: %w", name, err))
		}
	}
	return c.ok(failed)
}

func missing(keys map[string]nextKey, in map[string]bool) bool {
	for _, k := range keys {
		if _, there := in[k.Pub]; !there {
			return true
		}
	}
	return false
}

// answered are the keys that WireGuard knows, and whether it has shaken hands with them.
func (c *Call) answered() (out map[string]bool, up bool) {
	out = map[string]bool{}
	r := c.run("wg", "show", c.iface, "latest-handshakes")
	for line := range strings.Lines(r.out) {
		if f := strings.Fields(line); len(f) == 2 {
			at, err := strconv.ParseInt(f[1], 10, 64)
			out[f[0]] = err == nil && at > 0
		}
	}
	return out, r.code == 0
}

// watchNextKeys looks whether a key that waits has connected: twice a second just after a sign-in, when somebody sits in front of it, and then every
// second: until the new key takes over, the device has a connection that nothing passes. While none waits this only looks at a file.
func (h *Helper) watchNextKeys(stop <-chan struct{}) {
	wait, said := time.Duration(0), ""
	for {
		select {
		case <-stop:
			return
		case <-time.After(max(wait, 500*time.Millisecond)):
		}
		var err error
		wait, err = h.lookAtNextKeys()
		if text := fmt.Sprint(err); err == nil {
			said = ""
		} else if text != said {
			said = text
			log.Printf("the new key of a device did not take over: %v", err)
		}
	}
}

func (h *Helper) lookAtNextKeys() (wait time.Duration, err error) {
	defer func() {
		if p := recover(); p != nil {
			wait, err = time.Minute, fmt.Errorf("it broke off: %v", p)
		}
	}()
	saved := map[string]nextKey{}
	if st, err := os.Stat(h.nextKeysFile()); err != nil || st.Size() < 5 || !readJSON(h.nextKeysFile(), &saved) || len(saved) == 0 {
		return 0, nil //nolint:nilerr // none waits
	}
	wait = time.Second
	c := &Call{Helper: h}
	if err := c.load(); err != nil {
		return wait, err
	}
	used, up := c.answered()
	now := up && missing(c.nextKeys(), used)
	for _, k := range saved {
		now = now || used[k.Pub]
		if since := time.Since(time.Unix(k.At, 0)); since > 0 && since < nextKeyBusy {
			wait = 0
		}
	}
	if now {
		if _, err = h.Do([]string{"client-key-used"}, strings.NewReader("")); err != nil && wait > 0 { // the others that wait should not wait for one that fails
			wait = 10 * time.Second
		}
	}
	return wait, err
}
