package root

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// kernel is the part of Linux that decides where a device's packets go: the firewall, the routes and the links. After
// each command it looks whether the devices in guard could leave through this server, so that no moment is missed.
type kernel struct {
	chains map[string][]string // "table CHAIN": its rules
	routes map[string][]ipRow  // "-4 51901", "-4 main"
	rules  []ipRow             // of IPv4
	cards  map[string]bool
	peers  map[string]string // card: the other side's key
	dns    map[string]bool   // the dnsmasqs that run, by port

	conf   string // what WireGuard's file says, and what WireGuard took of it last
	synced string
	guard  []string
	leaked []string
	calls  int
	broken int  // the number of the command that fails, and with stuck all after it
	stuck  bool //
}

func newKernel() *kernel {
	k := &kernel{chains: map[string][]string{}, cards: map[string]bool{"eth0": true, "wg0": true}, peers: map[string]string{},
		routes: map[string][]ipRow{"-4 main": {{Dst: "default", Dev: "eth0"}}}, rules: []ipRow{{Priority: 32766, Src: "all", Table: "main"}}}
	for _, name := range []string{"filter INPUT", "filter FORWARD", "nat PREROUTING", "nat POSTROUTING", "mangle FORWARD"} {
		k.chains[name] = nil
	}
	return k
}

type packet struct { // comes in on wg0; without out it is for this server
	from, to, out, port string
	proto               string // "": udp
	answer              bool   // to something that the other side began
	stray               bool   // of a TCP connection that this server knows nothing of
}

// through walks a chain and what it jumps to: ACCEPT, DROP, RETURN, where DNAT sends it, or "" when no rule fits.
func (k *kernel) through(chain string, p packet) string {
	table, _, _ := strings.Cut(chain, " ")
	inside := func(ip, network string) bool {
		n, ok := parseNet(network)
		a, _ := parseNet(ip)
		return ok && n.Contains(a.Addr())
	}
	for _, rule := range k.chains[chain] {
		words, fits, does := strings.Fields(rule), true, ""
		for i := 0; i+1 < len(words); i += 2 {
			switch key, v := words[i], words[i+1]; key {
			case "-i":
				fits = fits && v == "wg0"
			case "-o":
				fits = fits && v == p.out
			case "-s":
				fits = fits && inside(p.from, v)
			case "-d":
				fits = fits && inside(p.to, v)
			case "-p":
				fits = fits && (v == p.proto || v == "udp" && p.proto == "")
			case "--dport":
				low, high, many := strings.Cut(v, ":")
				fits = fits && (v == p.port || many && atoi(low) <= atoi(p.port) && atoi(p.port) <= atoi(high))
			case "--ctstate":
				fits = fits && (v == "NEW" && p.stray || strings.Contains(v, "ESTABLISHED") && p.answer)
			case "-j":
				does = v
			case "--to-destination":
				does = v
			}
		}
		if !fits {
			continue
		}
		if _, ours := k.chains[table+" "+does]; ours {
			does = k.through(table+" "+does, p)
		}
		if does == "RETURN" {
			return ""
		}
		if does != "" {
			return does
		}
	}
	return ""
}

// forwarded says over which card a packet of this device leaves, or "". What no rule decides is let through: the
// kernel's own default, and the worst case.
func (k *kernel) forwarded(p packet) string {
	slices.SortStableFunc(k.rules, func(a, b ipRow) int { return a.Priority - b.Priority })
	for _, r := range k.rules {
		if r.Priority == 5180 || r.Src != "all" && r.Src != p.from {
			continue
		}
		routes := slices.DeleteFunc(slices.Clone(k.routes["-4 "+fmt.Sprint(r.Table)]), func(x ipRow) bool {
			n, ok := parseNet(x.Dst)
			a, _ := parseNet(p.to)
			return ok && !n.Contains(a.Addr())
		})
		slices.SortStableFunc(routes, func(a, b ipRow) int { return a.MTU - b.MTU }) // MTU holds the metric here
		if len(routes) > 0 {
			p.out = routes[0].Dev
			break
		}
	}
	if p.out == "" || k.through("filter FORWARD", p) == "DROP" {
		return ""
	}
	return p.out
}

// leaks are the ways out that a device with this address has through this server.
func (k *kernel) leaks(ip string) (out []string) {
	if card := k.forwarded(packet{from: ip, to: "192.0.2.1", port: "443"}); card != "" {
		out = append(out, "internet over "+card)
	}
	for _, server := range []string{"10.8.0.1", "9.9.9.9"} {
		p := packet{from: ip, to: server, port: "53"}
		if to := k.through("nat PREROUTING", p); to != "" {
			p.to, p.port, _ = strings.Cut(to, ":")
		}
		if p.to != "10.8.0.1" {
			if card := k.forwarded(p); card != "" {
				out = append(out, "DNS over "+card)
			}
		} else if k.dns[p.port] && k.through("filter INPUT", p) != "DROP" {
			out = append(out, "DNS asked by port "+p.port)
		}
	}
	return out
}

func (k *kernel) run(stdin string, argv []string) result {
	k.calls++
	r := k.do(stdin, argv)
	for _, ip := range k.guard {
		if n, _ := parseNet("10.8.0.0/24"); k.conf != "" && !n.Contains(netip.MustParseAddr(ip)) && !strings.Contains(k.synced, ip+"/32") {
			continue // WireGuard takes nothing from this address
		}
		for _, way := range k.leaks(ip) {
			k.leaked = append(k.leaked, fmt.Sprintf("%s: %s after %s", ip, way, strings.Join(argv, " ")))
		}
	}
	return r
}

func (k *kernel) do(stdin string, argv []string) result {
	no := result{code: 1, err: "refused"}
	if k.calls == k.broken || k.stuck && k.broken > 0 && k.calls > k.broken {
		return no
	}
	said := func(v any) result {
		text, _ := json.Marshal(v)
		return result{out: string(text)}
	}
	line := strings.Join(argv, " ")
	switch argv[0] {
	case "iptables-restore":
		table := strings.TrimPrefix(strings.SplitN(stdin, "\n", 2)[0], "*") + " "
		for ln := range strings.Lines(stdin) {
			if name, ok := strings.CutPrefix(ln, ":"); ok {
				k.chains[table+strings.Fields(name)[0]] = nil
			} else if rule, ok := strings.CutPrefix(ln, "-A "); ok {
				name, rule, _ := strings.Cut(strings.TrimSpace(rule), " ")
				k.chains[table+name] = append(k.chains[table+name], rule)
			}
		}
	case "iptables":
		table, args := "filter ", argv[1:]
		if args[0] == "-t" {
			table, args = args[1]+" ", args[2:]
		}
		verb, name, rest := args[0], table+args[1], args[2:]
		rules, there := k.chains[name]
		if verb == "-N" {
			if there {
				return no
			}
			k.chains[name] = nil
			return result{}
		}
		if !there {
			return no
		}
		at := 0
		if len(rest) > 0 && atoi(rest[0]) > 0 {
			at, rest = atoi(rest[0]), rest[1:]
		}
		rule := strings.Join(rest, " ")
		has := slices.Index(rules, rule)
		switch {
		case verb == "-S":
			out := "-N " + args[1] + "\n"
			for _, r := range rules {
				out += "-A " + args[1] + " " + r + "\n"
			}
			return result{out: out}
		case verb == "-I":
			k.chains[name] = slices.Insert(rules, max(at-1, 0), rule)
		case verb == "-A":
			k.chains[name] = append(rules, rule)
		case verb == "-D" && at > 0:
			k.chains[name] = slices.Delete(rules, at-1, at)
		case has < 0:
			return no
		case verb == "-D":
			k.chains[name] = slices.Delete(rules, has, has+1)
		}
	case "wg-quick":
		return result{out: k.conf}
	case "wg":
		if strings.HasPrefix(line, "wg syncconf wg0 ") {
			k.synced = readText(argv[3])
		} else if strings.HasPrefix(line, "wg syncconf ") {
			k.peers[argv[2]] = pubKey
		}
		if line == "wg show all transfer" {
			out := ""
			for card, pub := range k.peers {
				out += card + "\t" + pub + "\t" + fmt.Sprint(100+k.calls) + "\t5\n"
			}
			return result{out: out}
		}
	case "ip":
		var family, table string
		words := slices.DeleteFunc(argv[1:], func(w string) bool {
			if w == "-4" || w == "-6" {
				family = w
			}
			return strings.HasPrefix(w, "-")
		})
		opt := func(key string) string {
			if i := slices.Index(words, key); i >= 0 && i+1 < len(words) {
				return words[i+1]
			}
			return ""
		}
		if table = opt("table"); table == "" {
			table = "main"
		}
		switch at := family + " " + table; words[0] + " " + words[1] {
		case "link show":
			rows := []ipRow{}
			for card := range k.cards {
				rows = append(rows, ipRow{Ifname: card, MTU: 1420})
			}
			return said(rows)
		case "link add":
			k.cards[words[2]] = true
		case "link del":
			delete(k.cards, words[2])
			delete(k.peers, words[2])
			for name, rows := range k.routes {
				k.routes[name] = slices.DeleteFunc(rows, func(r ipRow) bool { return r.Dev == words[2] })
			}
		case "route replace":
			dev := opt("dev")
			if dev != "" && !k.cards[dev] {
				return no
			}
			to := strings.TrimPrefix(strings.Join(words[2:4], " "), "unreachable ")
			row := ipRow{Dst: strings.Fields(to)[0], Dev: dev, MTU: atoi(opt("metric")), Protocol: opt("proto")}
			k.routes[at] = append(slices.DeleteFunc(k.routes[at], func(r ipRow) bool { return r.Dst == row.Dst && r.MTU == row.MTU }), row)
		case "route show":
			return said(k.routes[at])
		case "route del":
			k.routes[at] = slices.DeleteFunc(k.routes[at], func(r ipRow) bool { return r.Dst == words[2] && r.Dev == opt("dev") })
		case "rule show":
			if family == "-6" {
				return said([]ipRow{})
			}
			return said(k.rules)
		case "rule add", "rule del":
			if family == "-6" {
				break
			}
			row := ipRow{Priority: atoi(opt("pref")), Src: opt("from"), Table: opt("lookup")}
			if row.Src == "" {
				row.Src = "all"
			}
			k.rules = slices.DeleteFunc(k.rules, func(r ipRow) bool { return r.Priority == row.Priority && r.Src == row.Src })
			if words[1] == "add" {
				k.rules = append(k.rules, row)
			}
		default:
			return said([]ipRow{})
		}
	}
	return result{}
}

// started is a server after a restart: nothing of the firewall is there but the rule that holds everything back.
func (k *kernel) started(c *Call) {
	guard := k.guard
	*k = *newKernel()
	k.guard, k.chains["filter FORWARD"] = guard, []string{c.held()}
}

func directCall(t *testing.T) (*Call, *kernel) {
	t.Helper()
	c, _ := netCall(t)
	if err := writeNew(c.wgConf(), "[Interface]\n", 0o600); err != nil { // nas is on as well
		t.Fatal(err)
	}
	k := newKernel()
	c.Stand = k.run
	return c, k
}

func (k *kernel) must(t *testing.T, c *Call, line string) {
	t.Helper()
	if _, err := c.Do(strings.Fields(line), strings.NewReader("")); err != nil {
		t.Fatalf("%s: %v", line, err)
	}
	// The dnsmasqs: this server's own, and one for each exit that is in use here.
	k.dns = map[string]bool{"53": true, "10531": true, "10532": true}
}

const phoneIP, nasIP = "10.8.0.2", "10.8.0.3"

// A device with its own connection to an exit never leaves here: not its internet and not its DNS, whatever happens to
// the exit, to the links and to the server, until it chooses again. The others go on as before.
func TestADirectDeviceNeverLeavesHere(t *testing.T) {
	c, k := directCall(t)
	k.must(t, c, "net-apply")
	if got := k.leaks(phoneIP); len(got) != 3 {
		t.Fatal("this test can not see a leak:", got)
	}
	k.must(t, c, "exit-set phone us home")
	k.must(t, c, "exit-direct phone uk")
	k.guard = []string{phoneIP}
	if got := k.leaks(phoneIP); len(got) > 0 {
		t.Fatal("at once:", got)
	}
	others := func(when string) {
		t.Helper()
		if got := k.leaks(nasIP); len(got) != 3 {
			t.Errorf("%s: a device without the app can only reach %v", when, got)
		}
	}
	others("at once")
	for _, step := range []string{"exit-direct phone us", "exit-direct phone uk", "net-apply c2c=on", "exit-set nas uk", "links-check", "exit-set nas", "provider-remove uk", "links-check"} {
		k.must(t, c, step)
		others(step)
	}
	var st netState
	if !readJSON(c.netFile(), &st) || st.Exits["phone"] != "uk" || !slices.Equal(st.Direct, []string{"phone"}) || len(st.ExitHome) > 0 {
		t.Fatalf("the lock went with the exit: %+v", st)
	}
	k.started(c)
	k.must(t, c, "net-apply")
	others("after a start")
	if len(k.leaked) > 0 {
		t.Fatal(strings.Join(k.leaked, "\n"))
	}
	k.guard = nil
	k.must(t, c, "exit-set phone")
	if got := k.leaks(phoneIP); len(got) != 3 {
		t.Error("it chose this server and has only", got)
	}
	// A later device with this name and address starts without it.
	k.must(t, c, "exit-direct phone us")
	k.must(t, c, "remove phone")
	if got := k.leaks(phoneIP); len(got) != 3 || len(c.loadNet().Direct) > 0 {
		t.Error("the lock stayed for the next device:", got, c.loadNet())
	}
}

// Every command fails once, alone or with all that come after it: while the lock is made, after a start, and during
// another device's change.
func TestALockThatFailsHalfway(t *testing.T) {
	for _, then := range []string{"exit-direct phone uk", "net-apply", "exit-set nas uk"} {
		for _, stuck := range []bool{false, true} {
			t.Run(fmt.Sprint(then, ", and all after it: ", stuck), func(t *testing.T) {
				t.Parallel()
				for n, reached := 1, true; reached; n++ {
					c, k := directCall(t)
					locks := strings.Contains(then, "direct")
					if locks {
						k.must(t, c, "net-apply")
					} else {
						k.must(t, c, "exit-direct phone uk")
						k.guard = []string{phoneIP}
					}
					if then == "net-apply" {
						k.started(c)
					}
					k.broken, k.stuck = k.calls+n, stuck
					_, err := c.Do(strings.Fields(then), nil)
					reached = k.calls >= k.broken
					k.dns = map[string]bool{"53": true, "10531": true} // they start next, whatever failed
					// A lock that was refused: the device is told, and does not use its own connection either.
					if got := append(k.leaked, k.leaks(phoneIP)...); len(got) > 0 && !(locks && err != nil) {
						// Without any firewall after a start names are answered, as for every device, until the next look.
						if then == "net-apply" && stuck && len(got) == 1 && got[0] == "DNS asked by port 53" {
							k.broken = 0
							k.must(t, c, "links-check")
							got = k.leaks(phoneIP)
						}
						if len(got) > 0 {
							t.Errorf("command %d fails:\n%s", n, strings.Join(got, "\n"))
						}
					}
				}
			})
		}
	}
}
