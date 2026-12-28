package root

import (
	"archive/tar"
	"bytes"
	"cmp"
	"compress/gzip"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// DNS as the devices see it: what their profiles say and whether it answers. And which DNS this server itself asks.

var dnsCommands = map[string]command{
	"dns-status":        {run: (*Call).cmdDNSStatus},
	"dns-bypass-status": {run: (*Call).cmdDNSBypass},
	"dns-check":         {run: (*Call).cmdDNSCheck},
	"dns-save":          {run: (*Call).cmdDNSSave, changes: true},
	"dns-rewrite":       {run: (*Call).cmdDNSRewrite, changes: true},
	"dns-fix-stale":     {run: (*Call).cmdDNSFixStale, changes: true},
	"server-dns-status": {run: (*Call).cmdOwnDNS},
	"server-dns-apply":  {run: (*Call).cmdOwnDNSApply, changes: true},
	"zone-status":       {run: (*Call).cmdZoneStatus},
	"zone-enable":       {run: (*Call).cmdZoneEnable, changes: true},
	"zone-disable":      {run: (*Call).cmdZoneDisable, changes: true},
	"zone-reconcile":    {run: (*Call).cmdZoneReconcile, changes: true},
	"zone-add":          {run: (*Call).cmdZoneAdd, changes: true},
	"zone-delete":       {run: (*Call).cmdZoneDelete, changes: true},
}

const (
	dnsTestName = "example.com"
	dnsWait     = 3 * time.Second
	noDNS       = refusal("no DNS servers configured; set them first")
)

var (
	testNameRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,253}$`)
	listenerRe = regexp.MustCompile(`users:\(\("([^"]+)"`)
)

func validDNSServer(text string) error {
	if a, err := netip.ParseAddr(text); err != nil || !a.Is4() {
		return die("bad DNS server %s (want an IPv4 address)", quoted(text))
	}
	return nil
}

func validDNSName(text string) (string, error) {
	text = strings.TrimRight(strings.TrimSpace(text), ".")
	if !testNameRe.MatchString(text) || strings.Contains(text, "..") {
		return "", die("bad test name %s", quoted(text))
	}
	return text, nil
}

func isAddress(text string) bool { _, err := netip.ParseAddr(text); return err == nil }

// givenDNS is the DNS that new devices get.
func (c *Call) givenDNS() []string {
	return slices.DeleteFunc([]string{c.server["DNS1"], c.server["DNS2"]}, func(s string) bool { return s == "" })
}

// profileDNS is what a device's profile says: its DNS servers and search domains, and whether everything goes
// through the VPN. stale: everything does, but its servers are not those that new devices get.
func (c *Call) profileDNS(name string) (dns []string, full, stale bool, err error) {
	allowed, err := c.profileList(name, "Peer", "AllowedIPs")
	if err != nil {
		return []string{}, false, false, err
	}
	listed, err := c.profileList(name, "Interface", "DNS")
	dns, full = append([]string{}, listed...), slices.Contains(allowed, "0.0.0.0/0")
	servers := slices.DeleteFunc(listed, func(d string) bool { return !isAddress(d) })
	given := c.givenDNS()
	return dns, full, full && len(given) > 0 && !slices.Equal(servers, given), err
}

func (c *Call) cmdDNSStatus([]string) error {
	all, _ := c.devices()
	full, split, count := []any{}, []any{}, 0
	for _, d := range all {
		dns, whole, stale, err := c.profileDNS(d.Name)
		switch {
		case err != nil:
		case whole:
			full = append(full, map[string]any{"name": d.Name, "dns": dns, "needs_update": stale})
		default:
			split = append(split, map[string]any{"name": d.Name, "dns": dns})
		}
		if stale {
			count++
		}
	}
	return c.answer(map[string]any{
		"dns1": c.server["DNS1"], "dns2": c.server["DNS2"], "clients": full, "split_clients": split, "needs_update_count": count,
	})
}

func (c *Call) cmdDNSBypass([]string) error {
	all, _ := c.devices()
	out := []any{}
	for _, d := range all {
		dns, full, _, _ := c.profileDNS(d.Name) // one without a profile is listed too
		out = append(out, map[string]any{
			"name": d.Name, "dns": dns, "full_tunnel": full, "via_server": slices.Contains(dns, c.vpnIP()),
		})
	}
	return c.answer(map[string]any{"dns_servers": c.givenDNS(), "clients": out})
}

func (c *Call) cmdDNSCheck(args []string) error {
	if len(args) == 0 {
		return die("usage: dns-check SERVER [NAME]")
	}
	server, name := strings.TrimSpace(args[0]), dnsTestName
	err := validDNSServer(server)
	if err == nil && len(args) > 1 {
		name, err = validDNSName(args[1])
	}
	if err != nil {
		return err
	}
	a := c.askDNS(server, name, "A", dnsWait)
	if server == c.vpnIP() {
		a.Detail += " (this server's VPN address — listening there)"
	}
	return c.answer(a)
}

func (c *Call) cmdDNSSave(args []string) error {
	opts, err := arguments(args, "dns1", "dns2", "override", "test")
	if err != nil {
		return err
	}
	if v, given := opts["override"]; given && v != "on" && v != "off" {
		return die("override must be on or off")
	}
	if _, given := opts["dns1"]; !given {
		return die("dns1 is required")
	}
	saved, err := c.saveClientDNS(opts["dns1"], opts["dns2"], opts["test"], opts["override"] == "on")
	if err != nil {
		return err
	}
	return c.answer(saved)
}

// saveClientDNS sets what new devices use as DNS. Unless force, both servers must answer.
func (c *Call) saveClientDNS(dns1, dns2, test string, force bool) (map[string]any, error) {
	servers := []string{dns1}
	if dns2 == "none" || dns2 == "-" {
		dns2 = ""
	}
	if dns2 != "" {
		servers = append(servers, dns2)
	}
	for _, server := range servers {
		if err := validDNSServer(server); err != nil {
			return nil, err
		}
	}
	test, err := validDNSName(cmp.Or(test, dnsTestName))
	if err != nil {
		return nil, err
	}
	if force {
		servers = nil // nobody has to answer
	}
	var silent []string
	why := ""
	for _, server := range servers {
		if a := c.askDNS(server, test, "A", dnsWait); !a.Reachable {
			silent, why = append(silent, server), cmp.Or(why, a.Detail)
		}
	}
	if len(silent) > 0 {
		return nil, die("refusing to save: %s did not answer for %s (%s). Tick override to save anyway.",
			strings.Join(silent, ", "), test, why)
	}
	backup, err := c.saveServer(map[string]string{"DNS1": dns1, "DNS2": dns2})
	return map[string]any{"ok": true, "dns1": dns1, "dns2": dns2, "backup": backup}, err
}

func (c *Call) cmdDNSRewrite(args []string) error {
	var chosen, split []string
	search := ""
	for _, a := range args {
		var err error
		switch k, v, _ := strings.Cut(a, "="); {
		case k == "search":
			search, err = validDNSName(v)
		case k != "client" && k != "split_client":
			err = die("unknown dns key %s", quoted(k))
		case !validName(v):
			err = die("invalid client name %s", quoted(v))
		case k == "client":
			chosen = append(chosen, v)
		default:
			split = append(split, v)
		}
		if err != nil {
			return err
		}
	}
	if len(chosen)+len(split) == 0 {
		return die("no clients chosen")
	}
	if len(c.givenDNS()) == 0 {
		return noDNS
	}
	names, skipped := []string{}, []string{}
	for _, name := range chosen {
		_, full, _, err := c.profileDNS(name)
		switch {
		case err != nil:
			return err
		case full:
			names = append(names, name)
		case !slices.Contains(split, name): // it has a DNS of its own, unless it is asked for by that name
			skipped = append(skipped, name)
		}
	}
	return c.rewriteDNS(append(names, split...), skipped, search)
}

// cmdDNSFixStale is for every device whose DNS is not what new ones get.
func (c *Call) cmdDNSFixStale([]string) error {
	if len(c.givenDNS()) == 0 {
		return noDNS
	}
	all, err := c.devices()
	if err != nil {
		return err
	}
	var names []string
	for _, d := range all {
		_, _, stale, err := c.profileDNS(d.Name)
		if err != nil {
			return err
		}
		if stale {
			names = append(names, d.Name)
		}
	}
	return c.rewriteDNS(names, []string{}, "")
}

// rewriteDNS puts the DNS that new devices get into these profiles. A search domain in one stays, unless search is
// a new one. The profiles as they were are kept with the backups.
func (c *Call) rewriteDNS(names, skipped []string, search string) error {
	want := c.givenDNS()
	if search != "" && !slices.Contains(want, search) {
		want = append(want, search)
	}
	changed, texts := []string{}, map[string]string{}
	for _, name := range names {
		dns, _, _, err := c.profileDNS(name)
		if err != nil {
			return err
		}
		line := slices.Clone(want)
		for _, d := range dns {
			if search == "" && !isAddress(d) && !slices.Contains(line, d) {
				line = append(line, d)
			}
		}
		if !slices.Equal(line, dns) && !slices.Contains(changed, name) {
			changed = append(changed, name)
			texts[name] = setLine(readText(c.profile(name)), "Interface", "DNS", strings.Join(line, ", "))
		}
	}
	backup, err := c.keepProfiles(changed)
	if err != nil {
		return err
	}
	for _, name := range changed {
		if err := c.saveProfile(name, texts[name]); err != nil {
			return err
		}
	}
	return c.answer(map[string]any{
		"ok": true, "dns": want, "clients_changed": changed, "skipped_split": skipped, "backup": backup,
	})
}

// keepProfiles saves these devices' profiles, and their copies in PROFILE_HOME, and returns the file's name.
func (c *Call) keepProfiles(names []string) (string, error) {
	if len(names) == 0 {
		return "", nil
	}
	var data bytes.Buffer
	packed := gzip.NewWriter(&data)
	archive := tar.NewWriter(packed)
	for _, name := range names {
		for _, p := range [][2]string{{"", c.profile(name)}, {"home-", filepath.Join(c.homeCopies(), name+".conf")}} {
			st, err := os.Lstat(p[1])
			if err != nil || !st.Mode().IsRegular() || !filepath.IsAbs(p[1]) {
				continue
			}
			head, err := tar.FileInfoHeader(st, "")
			if err != nil {
				return "", err
			}
			head.Name = p[0] + name + ".conf"
			if err = archive.WriteHeader(head); err == nil {
				_, err = archive.Write([]byte(readText(p[1])))
			}
			if err != nil {
				return "", err
			}
		}
	}
	if err := errors.Join(archive.Close(), packed.Close()); err != nil {
		return "", err
	}
	name := fmt.Sprintf("dns-rewrite-%s-%08x.tar.gz", time.Now().Format("20060102-150405"), rand.Uint32()) //nolint:gosec // only a name
	return name, c.keepCopy(name, data.String())
}

// keepCopy saves something that is about to change, where the backups are.
func (c *Call) keepCopy(name, text string) error {
	dir := filepath.Join(c.State, "backups")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if st, err := os.Lstat(dir); err != nil || !st.IsDir() || !ownedByUs(st) {
		return die("refusing %s: not a directory owned by root", dir)
	}
	return errors.Join(os.Chmod(dir, 0o700), writeNew(filepath.Join(dir, name), text, 0o600)) //nolint:gosec // a folder
}

// ---- this server's own DNS

func nameserver(line string) string {
	if f := strings.Fields(line); len(f) > 1 && f[0] == "nameserver" {
		return f[1]
	}
	return ""
}

func (c *Call) cmdOwnDNS([]string) error {
	servers, own := []string{}, ""
	for line := range strings.Lines(readText(c.Resolv)) {
		if s := nameserver(line); s != "" {
			servers = append(servers, s)
			if s == "127.0.0.1" || s == "::1" {
				own = cmp.Or(own, s)
			}
		}
	}
	a := c.dnsAnswers("127.0.0.1")
	detail := fmt.Sprintf("nameserver %s, and this server's DNS answers there", own)
	if !a.Reachable {
		detail = fmt.Sprintf("this server's DNS is not answering at 127.0.0.1:53 (%s)", a.Detail)
	} else if own == "" {
		detail = fmt.Sprintf("nameserver(s) %s are not this server's own DNS", cmp.Or(strings.Join(servers, ", "), "(none)"))
	}
	return c.answer(map[string]any{"nameservers": servers, "via_local": a.Reachable && own != "", "detail": detail})
}

// cmdOwnDNSApply makes this server ask its own DNS server. The others stay in the file as comments.
func (c *Call) cmdOwnDNSApply([]string) error {
	if a := c.dnsAnswers("127.0.0.1"); !a.Reachable {
		return die("refusing: this server's DNS is not answering at 127.0.0.1:53 (%s); "+
			"this server would be left unable to resolve names", a.Detail)
	}
	data, err := os.ReadFile(c.Resolv)
	if err != nil {
		return err
	}
	old := string(data)
	lines := []string{"# OpsDesk VPN: this server resolves via its own DNS (opsdesk-vpn-dns).", "nameserver 127.0.0.1"}
	var others []string
	for line := range strings.Lines(old) {
		if s := nameserver(line); s != "" {
			lines = append(lines, "# fallback (previous): nameserver "+s)
		} else if line = strings.TrimRight(line, "\r\n"); strings.TrimSpace(line) != "" {
			others = append(others, line)
		}
	}
	backup := "server-resolv-" + time.Now().Format("20060102-150405") + ".bak"
	if err := c.keepCopy(backup, old); err != nil {
		return err
	}
	// Docker mounts this file into the container: it can be written, but not replaced by another.
	write := func(text string) error { return os.WriteFile(c.Resolv, []byte(text), 0o644) } //nolint:gosec // everybody reads it
	err = keepOld(old, write, func() error {
		if err := write(strings.Join(append(lines, others...), "\n") + "\n"); err != nil {
			return err
		}
		if a := c.askDNS("127.0.0.1", dnsTestName, "A", dnsWait); !a.Reachable {
			return die("rolled back: this server's DNS did not answer after the switch (%s); %s restored from %s",
				a.Detail, c.Resolv, backup)
		}
		return nil
	})
	if err != nil {
		return err
	}
	return c.answer(map[string]any{"ok": true, "backup": backup})
}

// port53 is which programs listen on the port of DNS.
func (h *Helper) port53() []string {
	var out []string
	for _, kind := range []string{"-lnup", "-lntp"} {
		for _, m := range listenerRe.FindAllStringSubmatch(h.run("ss", "-H", kind, "sport", "=", ":53").out, -1) {
			if !slices.Contains(out, m[1]) {
				out = append(out, m[1])
			}
		}
	}
	return out
}
