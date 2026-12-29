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
// assumed: before that there are no names. The web interface says which there are and which devices belong to one person; here they are
// checked, answered by the devices' DNS, and the firewall lets a person's own devices reach each other.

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

// cmdNamesSet takes all of it from stdin: {"names": {NAME: ADDRESS}, "own": {NAME: ADDRESS}, "groups": [[DEVICE, ...]], "ending": TEXT,
// "alone": BOOL}. Without "own" the names that a person wrote stay, and without "ending" that stays.
func (c *Call) cmdNamesSet([]string) error {
	var given struct {
		Names  map[string]string  `json:"names"`
		Own    *map[string]string `json:"own"`
		Groups [][]string         `json:"groups"`
		Ending *string            `json:"ending"`
		Alone  bool               `json:"alone"`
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
	all, err := c.devices()
	if err != nil {
		return err
	}
	st.Names, st.Groups = given.Names, nil
	for _, g := range given.Groups {
		g = slices.DeleteFunc(slices.Clone(g), func(name string) bool {
			return !slices.ContainsFunc(all, func(d device) bool { return d.Name == name }) // just removed
		})
		if slices.Sort(g); len(slices.Compact(g)) > 1 {
			st.Groups = append(st.Groups, slices.Compact(g))
		}
	}
	slices.SortFunc(st.Groups, slices.Compare)
	switch {
	case !slices.EqualFunc(st.Groups, old.Groups, slices.Equal):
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

// together are the rules that let the devices of one person reach each other.
func (p *netPlan) together() (fwd []string) {
	for _, group := range p.st.Groups {
		for _, a := range group {
			for _, b := range group {
				from, to := p.devices[a], p.devices[b]
				if a == b || !from.Enabled || !to.Enabled || from.IP == "" || to.IP == "" {
					continue
				}
				for _, ip := range []string{from.IP, p.out[a]} {
					if ip != "" {
						fwd = append(fwd, fmt.Sprintf("-s %s -d %s -i %s -o %s -j ACCEPT", ip, to.IP, p.iface, p.iface))
					}
				}
			}
		}
	}
	return fwd
}
