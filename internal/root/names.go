package root

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Names for the devices and for what is behind them, like lenovo.home.example. The owner of the server chooses the ending, and none is
// assumed: before that there are no names. The web interface says which there are and what each device may reach (reach.go); here they are
// checked and answered by the devices' DNS.

const namesMost = 2000

var hostLabelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

var endingRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)

// These are in memory: dnsmasq reads them again without a restart, as a user that sees nothing of the state folder. The first has
// the names, the second the ending that nobody else is asked for.
func (h *Helper) namesFile() string  { return filepath.Join(h.Run, "opsdesk-vpn-names") }
func (h *Helper) endingFile() string { return filepath.Join(h.Run, "opsdesk-vpn-ending") }

func endingText(st *netState) string {
	if st.Ending == "" || !st.EndingAlone {
		return ""
	}
	return "server=/" + st.Ending + "/\n"
}

func namesText(st *netState) string {
	all := maps.Clone(st.Names)
	if all == nil {
		all = map[string]string{}
	}
	maps.Copy(all, st.OwnNames) // what a person wrote comes first
	var out strings.Builder
	out.WriteString("# Written by OpsDesk VPN; changes here are overwritten.\n")
	if st.Ending == "" || !endingRe.MatchString(st.Ending) {
		return out.String()
	}
	for _, name := range slices.Sorted(maps.Keys(all)) {
		if ip, err := netip.ParseAddr(all[name]); err == nil && hostLabelRe.MatchString(name) {
			fmt.Fprintf(&out, "%s %s.%s %s\n", ip, name, st.Ending, name)
		}
	}
	return out.String()
}

// tellNames gives them to every DNS server of ours that runs.
func (c *Call) tellNames(st *netState) error {
	same := true
	for path, text := range map[string]string{c.namesFile(): namesText(st), c.endingFile(): endingText(st)} {
		if exists(path) && readText(path) == text {
			continue
		}
		if same = false; writeNew(path, text, 0o644) != nil {
			return die("%s could not be written", path)
		}
	}
	if same {
		return nil
	}
	slots := []int{0}
	confs, _ := filepath.Glob(filepath.Join(c.dnsRun(), "exit*.conf"))
	for _, path := range confs {
		slots = append(slots, atoi(strings.TrimSuffix(strings.TrimPrefix(filepath.Base(path), "exit"), ".conf")))
	}
	for _, slot := range slots {
		readAgain(c.dnsPID(slot))
	}
	return nil
}

// goodNames refuses what may not get into the DNS: an ending or an address of the internet would send people somewhere else.
func goodNames(names map[string]string) error {
	if len(names) > namesMost {
		return die("too many names")
	}
	for name, text := range names {
		ip, err := netip.ParseAddr(text)
		if !hostLabelRe.MatchString(name) || name == "localhost" {
			return die("bad name %s", quoted(name))
		}
		if err != nil || !ip.Is4() || !privateNet(one(ip)) {
			return die("bad address for %s: only addresses of home and office networks have a name here", quoted(name))
		}
	}
	return nil
}

// cmdNamesSet takes all of it from stdin: {"names": {NAME: ADDRESS}, "own": {NAME: ADDRESS}, "reach": {DEVICE: [DEVICE, ...]}, "ending": TEXT,
// "alone": BOOL}. What is not given stays as it is.
func (c *Call) cmdNamesSet([]string) error {
	var given struct {
		Names  map[string]string   `json:"names"`
		Own    *map[string]string  `json:"own"`
		Reach  map[string][]string `json:"reach"`
		Ending *string             `json:"ending"`
		Alone  bool                `json:"alone"`
	}
	if err := json.NewDecoder(io.LimitReader(c.in, 512<<10)).Decode(&given); err != nil {
		return err
	}
	st := c.loadNet()
	old := *st
	if given.Own != nil {
		st.OwnNames = *given.Own
	}
	if given.Ending != nil {
		if st.Ending, st.EndingAlone = *given.Ending, given.Alone; st.Ending != "" && (!endingRe.MatchString(st.Ending) || len(st.Ending) > 100) {
			return die("bad ending %s", quoted(st.Ending))
		}
	}
	if err := goodNames(given.Names); err != nil {
		return err
	}
	if err := goodNames(st.OwnNames); err != nil {
		return err
	}
	st.Names = given.Names
	reach, err := c.goodReach(given.Reach)
	if err != nil {
		return err
	}
	if reach != nil {
		st.Reach = reach
	}
	switch {
	// The rules come before the names. A new device changes the names: where there are rules, it has to be in them.
	case !maps.EqualFunc(st.Reach, old.Reach, slices.Equal) || st.hasNames() != old.hasNames() || len(st.Reach) > 0 && !maps.Equal(st.Names, old.Names):
		err = c.changeNet(st, nil)
	case !maps.Equal(st.Names, old.Names) || !maps.Equal(st.OwnNames, old.OwnNames) || st.Ending != old.Ending || st.EndingAlone != old.EndingAlone:
		err = c.saveNet(st)
	}
	if err == nil {
		err = c.tellNames(st)
	}
	if err != nil {
		return err
	}
	return c.answer(map[string]any{"ok": true})
}
