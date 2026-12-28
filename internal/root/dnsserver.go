package root

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The DNS server for the devices: dnsmasq, with the internal names and ad blocking. All it reads is written here from
// what is saved. It cannot choose whom to ask by who asks, so each exit in use has one more: the same names and
// blocklist, on a port of its own, and each question to a public DNS server bound to the exit's link. A link that is
// down means no answer, never one from here.

var dnsServerCommands = map[string]command{
	"dns-server-status": {run: (*Call).cmdDNSServerStatus},
	"dns-server-save":   {(*Call).cmdDNSServerSave, true},
	"dns-pause":         {(*Call).cmdDNSPause, true},
	"dns-lists-update":  {(*Call).cmdDNSListsUpdate, true},
	"dns-lookup":        {run: (*Call).cmdDNSLookup},
	"dns-stats-collect": {run: (*Call).cmdDNSStatsCollect},
	"dns-client-stats":  {run: (*Call).cmdDNSClientStats},
	"dns-setup":         {(*Call).cmdDNSSetup, true},
}

// ---- the programs

// dnsRun is in memory: the query log and what belongs to the exits. Only root gets in.
func (h *Helper) dnsRun() string { return filepath.Join(h.Run, "opsdesk-vpn-dns") }

// dnsFiles are the settings and the process file of our dnsmasq, or with a slot those of an exit's.
func (h *Helper) dnsFiles(slot int) (conf, pid string) {
	if slot == 0 {
		return h.dnsConf(), filepath.Join(h.Run, "opsdesk-vpn-dnsmasq.pid")
	}
	base := filepath.Join(h.dnsRun(), fmt.Sprintf("exit%d", slot))
	return base + ".conf", base + ".pid"
}

func (h *Helper) procFile(pid int, name string) string {
	return readText(filepath.Join(h.Proc, strconv.Itoa(pid), name))
}

// dnsPID is our own dnsmasq, or with a slot that of an exit; 0 when it does not run. dnsmasq leaves the file behind,
// so by now it may name another program: the command line must fit.
func (h *Helper) dnsPID(slot int) int {
	conf, file := h.dnsFiles(slot)
	pid := readPID(file)
	argv := strings.Split(h.procFile(pid, "cmdline"), "\x00")
	if strings.HasSuffix(argv[0], "dnsmasq") && slices.Contains(argv, "--conf-file="+conf) {
		return pid
	}
	return 0
}

// stopDNS waits until dnsmasq is gone: its port must be free.
func (h *Helper) stopDNS(slot int) {
	pid := h.dnsPID(slot)
	stop(pid)
	for range 50 {
		collect("dnsmasq")
		stat := h.procFile(pid, "stat") // 123 (dnsmasq) S ...; Z is dead, but not ours to collect
		if stat == "" || strings.HasPrefix(stat[strings.LastIndex(stat, ")")+1:], " Z") {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// startDNS starts dnsmasq again with the settings as they are. It goes to the background once it listens.
func (h *Helper) startDNS(slot int) error {
	h.stopDNS(slot)
	conf, _ := h.dnsFiles(slot)
	if err := os.MkdirAll(h.dnsRun(), 0o700); err != nil {
		return err
	}
	r := h.runFor(2*time.Minute, "", "dnsmasq", "--conf-file="+conf)
	collect("dnsmasq")
	if r.code != 0 {
		return die("%s", r.why())
	}
	return nil
}

// restartDNS starts dnsmasq again with the files as they are.
func (c *Call) restartDNS() error { return c.startDNS(0) }

type dnsApplied struct {
	OK        bool `json:"ok"`
	Restarted bool `json:"restarted"`
	Unchanged bool `json:"unchanged,omitempty"`
	Blocked   int  `json:"blocked"`
}

// applyDNS writes the configuration from what is saved, has dnsmasq check it, and restarts it when it changed. When
// that fails, the files before are back and dnsmasq runs with them.
func (c *Call) applyDNS(restart bool) (dnsApplied, error) {
	st := c.dnsSettings()
	names, counts := c.listed(st)
	blocklist := c.renderBlocklist(st, names)
	res := dnsApplied{OK: true, Blocked: strings.Count(blocklist, "\nlocal=/")}
	files := map[string]string{
		c.dnsConf():       c.renderDNS(st, 0),
		c.zoneConf():      c.renderZone(),
		c.blocklistConf(): blocklist,
	}
	maps.DeleteFunc(files, func(path, text string) bool { return readText(path) == text })
	if restart && len(files) == 0 && c.dnsPID(0) > 0 { // a restart is a moment without DNS for every device
		c.followDNS(false)
		res.Unchanged = true
		return res, nil
	}
	first, stopped := !c.dnsOn(), false
	err := putBack(slices.Collect(maps.Keys(files)), func() error {
		for path, text := range files {
			if err := writeNew(path, text, 0o644); err != nil {
				return err
			}
		}
		if r := c.runFor(2*time.Minute, "", "dnsmasq", "--test", "--conf-file="+c.dnsConf()); r.code != 0 {
			return die("dnsmasq refused the new config: %s", r.why())
		}
		if !restart {
			return nil
		}
		stopped = true
		err := c.restartDNS()
		if err == nil {
			err = c.awaitDNS()
		}
		if err != nil {
			return die("DNS did not come back with the new settings (%v); the previous settings are back", err)
		}
		return nil
	})
	if err != nil || !restart {
		if stopped {
			_ = c.restartDNS()
		}
		return res, err
	}
	res.Restarted, st.BlockedCount, st.ListCounts = true, res.Blocked, counts
	if err := c.saveDNSSettings(st); err != nil {
		return res, err
	}
	c.followDNS(first)
	return res, nil
}

// awaitDNS waits for the first answer: dnsmasq reads the blocklist before it, a second for 250,000 names.
func (c *Call) awaitDNS() error {
	for end := time.Now().Add(2 * c.Verify); ; time.Sleep(time.Second / 4) {
		if answer := c.dnsAnswers("127.0.0.1"); answer.Reachable {
			return nil
		} else if time.Now().After(end) {
			return errors.New(answer.Detail)
		}
	}
}

// followDNS gives the exits' DNS the same change. The first time, the devices are sent to it. The main one works by
// now, and what fails here is tried again every half minute.
func (c *Call) followDNS(first bool) {
	apply := c.applyExitDNS
	if first {
		apply = c.applyNetwork
	}
	if err := apply(c.loadNet()); err != nil {
		log.Printf("ERROR the DNS of the exit nodes did not follow the change: %v", err)
	}
}

// ---- the exits

// exitsOf is the exit that each device goes out through, for those whose exit is there.
func (c *Call) exitsOf(st *netState) (map[string]*link, error) {
	links, err := c.activeLinks(st)
	if err != nil {
		return nil, err
	}
	chosen, err := c.exitChoices(st)
	out := map[string]*link{}
	for name, exit := range chosen {
		for _, l := range links {
			if l.Exit && l.Name == exit {
				out[name] = l
			}
		}
	}
	return out, err
}

// applyExitDNS runs one dnsmasq for each exit in use, whose questions leave through that exit. One that does not start
// leaves its devices without names, which exitDNSState says.
func (c *Call) applyExitDNS(st *netState) error {
	exits, err := c.exitsOf(st)
	if err != nil {
		return err
	}
	used := map[int]*link{}
	for _, l := range exits {
		if c.dnsOn() {
			used[l.Slot] = l
		}
	}
	old, _ := filepath.Glob(filepath.Join(c.dnsRun(), "exit*.conf"))
	for _, path := range old {
		slot := atoi(strings.TrimSuffix(strings.TrimPrefix(filepath.Base(path), "exit"), ".conf"))
		if slot > 0 && used[slot] == nil {
			c.stopDNS(slot)
			_ = removeFile(path)
		}
	}
	settings := c.dnsSettings()
	for _, slot := range slices.Sorted(maps.Keys(used)) {
		// dnsmasq reads these files once and knows the link by its number: a change in either must restart it.
		number, card := 0, used[slot].card()
		if found, err := net.InterfaceByName(card); err == nil {
			number = found.Index
		}
		conf, _ := c.dnsFiles(slot)
		text := c.renderDNS(settings, slot) + fmt.Sprintf("# link %d, names and blocklist %d %d\n",
			number, changedAt(c.zoneConf()), changedAt(c.blocklistConf()))
		if readText(conf) == text {
			if c.dnsPID(slot) > 0 {
				continue
			}
			log.Printf("the DNS of %s is not running: starting it", card)
		}
		if err := errors.Join(os.MkdirAll(c.dnsRun(), 0o700), writeNew(conf, text, 0o644)); err != nil {
			return err
		}
		if err := c.startDNS(slot); err != nil {
			log.Printf("ERROR the DNS of %s did not start: %v", card, err)
		}
	}
	return nil
}

func changedAt(path string) int64 {
	st, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return st.ModTime().UnixNano()
}

type exitDNS struct {
	State   string   `json:"state"` // ok, or why its questions do not leave through the exit
	Servers []string `json:"servers"`
}

// exitDNSState says for each device with an exit whether its DNS leaves there too. home: those that go out here now.
func (c *Call) exitDNSState(st *netState, home []string) (map[string]exitDNS, error) {
	exits, err := c.exitsOf(st)
	if err != nil {
		return nil, err
	}
	out, upstreams := map[string]exitDNS{}, c.dnsSettings().Upstreams
	own := slices.DeleteFunc(slices.Clone(upstreams), func(u string) bool { return !ownServer(u) })
	for name, exit := range exits {
		if slices.Contains(home, name) {
			continue
		}
		// What its own profile names. A public server there is answered by this one all the same.
		asks, elsewhere := false, []string{}
		words, _ := c.profileList(name, "Interface", "DNS")
		for _, word := range words {
			if a, err := netip.ParseAddr(word); err == nil { // the others are search domains
				asks = true
				if ownServer(word) && a.String() != c.vpnIP() {
					elsewhere = append(elsewhere, a.String())
				}
			}
		}
		state := exitDNS{"ok", []string{}}
		switch {
		case !c.dnsOn():
			state.State = "off"
		case !asks || len(elsewhere) > 0:
			state = exitDNS{"device", elsewhere}
		case c.dnsPID(exit.Slot) == 0:
			state.State = "down"
		case len(exitUpstreams(upstreams, exit.card())) == 0:
			state.State = "ipv6"
		case len(own) > 0:
			state = exitDNS{"own", own}
		}
		out[name] = state
	}
	return out, nil
}

// ---- the commands

// dnsServer is what the DNS page shows of the server itself.
func (c *Call) dnsServer() map[string]any {
	_ = c.countQueries() // up to now, not up to the last minute
	st, ip, running := c.dnsSettings(), c.vpnIP(), c.dnsPID(0) > 0
	answer := dnsAnswer{Detail: "the DNS service is not running"}
	if running {
		answer = c.dnsAnswers(cmp.Or(ip, "127.0.0.1"))
	}
	if !st.paused() {
		st.PausedUntil = 0
	}
	today, percent := c.loadCounts().Days[time.Now().Format(time.DateOnly)], 0.0
	if today[0] > 0 {
		percent, _ = strconv.ParseFloat(fmt.Sprintf("%.1f", 100*float64(today[1])/float64(today[0])), 64)
	}
	owners := c.port53()
	strange := slices.ContainsFunc(owners, func(program string) bool { return program != "dnsmasq" })
	return map[string]any{
		"installed": c.tool("dnsmasq") != "", "configured": c.dnsOn(), "running": running, "ready": answer.Reachable,
		"detail": answer.Detail, "vpn_ip": ip,
		"upstreams": st.Upstreams, "blocking": st.Blocking, "paused_until": st.PausedUntil, "nightly": st.Nightly,
		"lists": st.Lists, "allow": st.Allow, "presets": listPresets, "blocked_count": st.BlockedCount,
		"list_counts": st.ListCounts, "lists_updated": st.ListsUpdated, "lists_error": st.ListsError,
		"port53": map[string]any{
			"ok": true, "owners": owners, "conflict": strange,
			"detail": cmp.Or(strings.Join(owners, ", "), "(nothing listening on port 53)"),
		},
		"stats": map[string]any{"today": map[string]any{"queries": today[0], "blocked": today[1], "pct": percent}},
	}
}

func (c *Call) cmdDNSServerStatus([]string) error { return c.answer(c.dnsServer()) }

type dnsSaved struct {
	dnsApplied
	ListErrors []string `json:"list_errors"`
}

// changeDNS saves settings and applies them, with the lists fetched again when asked to. What is saved is what runs:
// when that fails, the old ones are back.
func (c *Call) changeDNS(old, st *dnsSettings, fetch bool) (dnsSaved, error) {
	res := dnsSaved{ListErrors: []string{}}
	err := keepOld(old, c.saveDNSSettings, func() (err error) {
		if fetch {
			res.ListErrors = c.fetchLists(st)
		}
		if err = c.saveDNSSettings(st); err == nil {
			res.dnsApplied, err = c.applyDNS(true)
		}
		return err
	})
	return res, err
}

// cmdDNSServerSave takes what changes of the settings from stdin, as JSON. A list that was never fetched is fetched.
func (c *Call) cmdDNSServerSave([]string) error {
	old, st := c.dnsSettings(), c.dnsSettings()
	body, err := io.ReadAll(io.LimitReader(c.in, 64<<10))
	if err != nil {
		return err
	}
	if len(body) > 0 && json.Unmarshal(body, &st.dnsChoices) != nil {
		return die("bad JSON")
	}
	if err := st.check(); err != nil {
		return err
	}
	if !st.Blocking || !old.Blocking {
		st.PausedUntil = 0
	}
	res, err := c.changeDNS(old, st, c.listsMissing(st))
	if err != nil {
		return err
	}
	return c.answer(res)
}

// cmdDNSListsUpdate fetches the lists again: from the page, or every night ("scheduled") when that is on.
func (c *Call) cmdDNSListsUpdate(args []string) error {
	st := c.dnsSettings()
	if !c.dnsOn() || !st.Blocking || !st.Nightly && len(args) > 0 && args[0] == "scheduled" {
		return c.answer(map[string]bool{"ok": true, "skipped": true})
	}
	res, err := c.changeDNS(st, st, true)
	if err != nil {
		return err
	}
	return c.answer(res)
}

const longestPause = 24 * 60

// cmdDNSPause turns ad blocking off for some minutes; 0 turns it on again.
func (c *Call) cmdDNSPause(args []string) error {
	if len(args) != 1 || !digitsRe.MatchString(args[0]) {
		return die("usage: dns-pause MINUTES")
	}
	minutes, st := atoi(args[0]), c.dnsSettings()
	if minutes > longestPause {
		return die("a pause is at most %d minutes", longestPause)
	}
	if !st.Blocking {
		return die("ad blocking is off")
	}
	st.PausedUntil = 0
	if minutes > 0 {
		st.PausedUntil = time.Now().Unix() + int64(minutes)*60
	}
	res, err := c.changeDNS(c.dnsSettings(), st, false)
	if err != nil {
		return err
	}
	return c.answer(struct {
		dnsApplied
		PausedUntil int64 `json:"paused_until"`
	}{res.dnsApplied, st.PausedUntil})
}

// endPause brings ad blocking back once its pause is over.
func (c *Call) endPause() error {
	if st := c.dnsSettings(); st.PausedUntil == 0 || st.paused() || !c.dnsOn() {
		return nil
	}
	unlock, err := lock(c.lockFile(), false)
	if unlock == nil { // another change is running: the next minute tries again
		return err
	}
	defer unlock()
	st := c.dnsSettings()
	st.PausedUntil = 0
	_, err = c.changeDNS(c.dnsSettings(), st, false)
	return err
}

// cmdDNSLookup says of a name whether it is blocked, by which lists, or an internal one, and what this DNS answers.
func (c *Call) cmdDNSLookup(args []string) error {
	if len(args) != 1 {
		return die("usage: dns-lookup NAME")
	}
	name := dnsDomain(args[0])
	if name == "" {
		return die("bad name %s", quoted(args[0]))
	}
	st, by, matched := c.dnsSettings(), []string{}, ""
	allowed := itOrAbove(name, func(d string) bool { return slices.Contains(st.Allow, d) })
	if st.Blocking && !st.paused() && allowed == "" {
		for _, address := range st.Lists {
			list := "\n" + readText(c.listFile(address))
			if d := itOrAbove(name, func(d string) bool { return strings.Contains(list, "\n"+d+"\n") }); d != "" {
				by, matched = append(by, address), cmp.Or(matched, d)
			}
		}
	}
	var answer any = struct{}{}
	if c.dnsPID(0) > 0 {
		answer = c.askDNS(cmp.Or(c.vpnIP(), "127.0.0.1"), name, "A", 3*time.Second)
	}
	return c.answer(map[string]any{
		"name": name, "internal": zoneOf(name, c.zones()) != "", "blocked": len(by) > 0, "blocked_by": by,
		"matched": matched, "allowed_by": allowed, "answer": answer,
	})
}

// cmdDNSSetup runs when the container starts. The first time it fetches the lists, and new devices get this DNS.
func (c *Call) cmdDNSSetup([]string) error {
	if c.tool("dnsmasq") == "" {
		return die("dnsmasq is not installed (package dnsmasq-base)")
	}
	others := slices.DeleteFunc(c.port53(), func(program string) bool { return program == "dnsmasq" })
	if len(others) > 0 && c.dnsPID(0) == 0 {
		return die("port 53 is in use by %s; stop it, then run: docker compose up -d", strings.Join(others, ", "))
	}
	first, st := !c.dnsOn(), c.dnsSettings()
	res, err := c.changeDNS(st, st, c.listsMissing(st))
	if err != nil {
		return err
	}
	// This server's own DNS may be the one it asks, and that answers now.
	if st = c.dnsSettings(); c.listsMissing(st) {
		if again, err := c.changeDNS(st, st, true); err == nil { // if not, blocking follows with the next update
			res = again
		}
	}
	if ip := c.vpnIP(); first && ip != "" && c.server["DNS1"] != ip { // once: a later choice stays
		if _, err := c.saveClientDNS(ip, "", "example.com", true); err != nil {
			return err
		}
	}
	return c.answer(res.dnsApplied)
}

// ---- AFTER THE MERGE: port53 is in dns.go, this one goes

var ssUserRe = regexp.MustCompile(`users:\(\("([^"]+)"`)

func (h *Helper) port53() []string {
	out := []string{}
	for _, m := range ssUserRe.FindAllStringSubmatch(h.runFor(10*time.Second, "", "ss", "-H", "-lnup", "sport", "=", ":53").out, -1) {
		out = append(out, m[1])
	}
	for _, m := range ssUserRe.FindAllStringSubmatch(h.runFor(10*time.Second, "", "ss", "-H", "-lntp", "sport", "=", ":53").out, -1) {
		if !slices.Contains(out, m[1]) {
			out = append(out, m[1])
		}
	}
	return out
}
