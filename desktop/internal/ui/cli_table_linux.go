//go:build linux

package ui

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"wintray/internal/core"
	"wintray/internal/vpn/wire"
)

// What a terminal shows of the VPN: this PC and the other devices as a table, one on a line, and below it only what is wrong.

// peer is a line of it: this PC, or another device.
type peer struct {
	Address string `json:"address"`
	Name    string `json:"name"`            // the word that is enough, or what the device is called when there are no names
	DNSName string `json:"dns_name"`        // with the ending
	Owner   string `json:"owner,omitempty"` // "": the server did not say
	Online  *bool  `json:"online,omitempty"`
	Direct  bool   `json:"direct,omitempty"`  // reached without the server in between, now
	Relayed bool   `json:"relayed,omitempty"` // this PC tries that, and it goes through the server now
	Self    bool   `json:"self,omitempty"`
}

func (m peer) row() []string {
	state := "-"
	switch {
	case m.Self:
	case m.Direct:
		state = "online, direct"
	case m.Relayed && m.Online != nil && *m.Online:
		state = "online, through the server"
	case m.Online != nil && *m.Online:
		state = "online"
	case m.Online != nil:
		state = "offline"
	}
	return []string{cmp.Or(m.Address, "-"), cmp.Or(m.Name, "-"), cmp.Or(m.Owner, "-"), state}
}

func short(name string) string {
	word, _, _ := strings.Cut(name, ".")
	return word
}

// machines are this PC first, and then the others by their address. known is what the server says, or nil: then it is what the
// service was told last, without who owns a device and whether it is there.
func (c *cli) machines(known *core.Status, st *wire.Status) []peer {
	self := peer{Self: true, Address: c.own(st)}
	if host, _ := os.Hostname(); host != "" {
		self.Name = wire.Self(host)
	}
	var others []peer
	if known != nil {
		me := known.Me
		if own := ownName(known); own != "" {
			self.Name, self.DNSName = short(own), own
		}
		if a, err := netip.ParseAddr(me.Address); err == nil {
			self.Address = a.String()
		}
		self.Owner = stripControl(me.Person)
		told := me.Address != "" // a server that says this says the rest too
		for _, n := range me.Names {
			a, err := netip.ParseAddr(n.Address)
			if err != nil {
				continue
			}
			m := peer{Address: a.String(), Name: stripControl(n.Device), Owner: stripControl(n.Person)}
			if n.Name != "" && wire.GoodNames(map[string]string{n.Name: m.Address}, me.Ending) == nil {
				m.Name, m.DNSName = short(n.Name), n.Name
			}
			if told && n.Device != "" {
				m.Online = &n.Online
			}
			others = append(others, m)
		}
	} else {
		for name, address := range st.Names {
			others = append(others, peer{Address: stripControl(address), Name: short(stripControl(name)), DNSName: stripControl(name)})
		}
	}
	for i := range others {
		others[i].Direct = slices.Contains(st.Direct, others[i].Address)
		others[i].Relayed = !others[i].Direct && slices.ContainsFunc(st.Peers, func(p wire.Peer) bool { return p.Address == others[i].Address })
	}
	slices.SortFunc(others, func(a, b peer) int {
		x, _ := netip.ParseAddr(a.Address)
		y, _ := netip.ParseAddr(b.Address)
		return cmp.Or(x.Compare(y), cmp.Compare(a.Name, b.Name))
	})
	return append([]peer{self}, others...)
}

// own is the address of this PC in the VPN, as its network cards have it: the one in the network of the server's own address.
// Everybody may look at that, also who may not read where the server is.
func (c *cli) own(st *wire.Status) string {
	server, err := netip.ParseAddr(st.Here)
	if err != nil {
		return ""
	}
	local := c.local
	if local == nil {
		local = func() (out []netip.Prefix) {
			all, _ := net.InterfaceAddrs()
			for _, a := range all {
				if p, err := netip.ParsePrefix(a.String()); err == nil {
					out = append(out, p)
				}
			}
			return out
		}
	}
	for _, p := range local() {
		if p.Bits() < p.Addr().BitLen() && p.Contains(server) && p.Addr() != server {
			return p.Addr().String()
		}
	}
	return ""
}

func (c *cli) table(rows [][]string) {
	w := tabwriter.NewWriter(c.out, 0, 0, 3, ' ', 0)
	for _, r := range rows {
		fmt.Fprintln(w, strings.Join(r, "\t"))
	}
	w.Flush()
}

func (c *cli) status() int {
	out, err := c.ask(wire.Request{Op: wire.OpStatus})
	if err != nil {
		c.problem(err)
		return cliNo
	}
	st, settings := out.Status, c.settings()
	code := cliOff
	if st != nil && st.Phase == "active" && st.Want && st.Connected {
		code = cliDone
	}
	var known *core.Status
	var all []peer
	if code == cliDone {
		known = c.known(settings, st)
		all = c.machines(known, st)
	}
	exit := ""
	if known != nil {
		exit = cmp.Or(known.Me.DirectExit, known.Me.Exit)
	}
	exit = stripControl(cmp.Or(exit, st.Exit))
	if c.json {
		text, _ := json.MarshalIndent(struct {
			Server   string       `json:"server"`
			Name     string       `json:"name,omitempty"` // what the other devices call this PC
			ExitNode string       `json:"exit_node,omitempty"`
			Machines []peer       `json:"machines,omitempty"`
			VPN      *wire.Status `json:"vpn"`
		}{strings.TrimPrefix(settings.Address, "https://"), ownName(known), exit, all, st}, "", "  ")
		fmt.Fprintln(c.out, string(text))
		return code
	}
	switch {
	case !st.There():
		c.say("Logged out. To connect this PC: sudo %s up", cliName)
		return code
	case !st.Want:
		c.say("Stopped. To connect: sudo %s up", cliName)
		return code
	case code != cliDone:
		_, why := VPNLine(st, time.Now())
		fmt.Fprintln(c.out, "Connecting...")
		if why = said(why); why != "" {
			fmt.Fprintln(c.out, "# "+why)
		}
		return code
	}
	rows := make([][]string, len(all))
	for i, m := range all {
		rows[i] = m.row()
	}
	c.table(rows)
	var notes []string
	if exit != "" {
		notes = append(notes, "Exit node: "+exit)
	}
	notes = append(notes, shareNotes(st.Share, known)...)
	if st.NamesProblem != "" {
		notes = append(notes, said(st.NamesProblem))
	}
	if st.Protection != nil {
		_, _, more := ProtectionLines(st)
		for _, n := range more {
			if n != "The internet is closed when the VPN drops" { // as it should be
				notes = append(notes, said(n))
			}
		}
		if !st.Protection.DNS {
			notes = append(notes, "DNS protection is off")
		}
	}
	if known == nil {
		why := "Your server did not answer, so this is what it said last"
		if !c.root {
			why = "For who owns a device and whether it is online: sudo " + cliName + " status"
		}
		notes = append(notes, why)
	}
	if len(notes) > 0 {
		fmt.Fprintln(c.out)
	}
	for _, n := range notes {
		fmt.Fprintln(c.out, "# "+n)
	}
	return code
}

// ip is the address of this PC in the VPN.
func (c *cli) ip() error {
	out, err := c.ask(wire.Request{Op: wire.OpStatus})
	if err != nil {
		return err
	}
	if !serverThere(out.Status) {
		return errors.New("Not connected. First: sudo " + cliName + " up")
	}
	address := c.own(out.Status)
	if known := c.known(c.settings(), out.Status); known != nil {
		if a, err := netip.ParseAddr(known.Me.Address); err == nil {
			address = a.String()
		}
	}
	if address == "" {
		return errors.New("The address is not known yet. Try again in a moment")
	}
	fmt.Fprintln(c.out, address)
	return nil
}

// pingName pings another device by its name, the word of it, or its address.
func (c *cli) pingName(name string) error {
	out, err := c.ask(wire.Request{Op: wire.OpStatus})
	if err != nil {
		return err
	}
	if !serverThere(out.Status) {
		return errors.New("Not connected. First: sudo " + cliName + " up")
	}
	address := ""
	if a, err := netip.ParseAddr(name); err == nil {
		address = a.String()
	}
	for _, m := range c.machines(c.known(c.settings(), out.Status), out.Status) {
		if address == "" && !m.Self && (strings.EqualFold(m.Name, name) || strings.EqualFold(m.DNSName, strings.TrimSuffix(name, "."))) {
			address = m.Address
		}
	}
	if _, err := netip.ParseAddr(address); err != nil {
		return errors.New("There is no device with that name. The devices: " + cliName + " status")
	}
	ping := c.ping
	if ping == nil {
		ping = func(address string) error {
			cmd := exec.Command("ping", "-c", "4", address)
			cmd.Stdout, cmd.Stderr = c.out, c.errs
			if err := cmd.Run(); err != nil {
				var gone *exec.Error
				if errors.As(err, &gone) {
					return errors.New("This PC has no ping. Install it: sudo apt install iputils-ping")
				}
				return errors.New("It did not answer")
			}
			return nil
		}
	}
	return ping(address)
}

// shareNotes say what became of the network that this PC shares and of it as an exit node, in the words of the window.
func shareNotes(s *wire.ShareStatus, known *core.Status) (notes []string) {
	if s == nil {
		return nil
	}
	lan := &core.LAN{}
	if known != nil && known.Me.LAN != nil && known.Me.LAN.Key == s.Key {
		lan = known.Me.LAN
	}
	line := func(what, state string, away bool) string {
		switch {
		case away:
			return "Shares " + what + ", but this PC is not on that network now"
		case state == "asked":
			return "Offers " + what + ": the owner of the server has to allow it on the server's page"
		case state == "refused":
			return "Offers " + what + ": the owner of the server did not allow it"
		case s.Active:
			return "Offers " + what + ", and it is in use by your server"
		}
		return "Offers " + what + ": the way from your server to this PC is not open yet"
	}
	if s.Net != "" {
		state := ""
		if lan.Net == s.Net {
			state = lan.State
		}
		notes = append(notes, line("its network "+s.Net, state, s.Away))
	}
	if s.Exit {
		notes = append(notes, line("to be an exit node", lan.Exit, false))
	}
	return notes
}
