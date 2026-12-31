package root

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

const nobody = 99999000 // no process has a number like this, so none is stopped by mistake

// dnsCall is testCall with a domain, and dnsmasq set up; pids says which of them run: 0 the main one, else an exit's.
func dnsCall(t *testing.T, pids ...int) *Call {
	t.Helper()
	c := testCall(t)
	c.Proc = filepath.Join(c.Run, "proc")
	put(t, filepath.Join(c.Proc, "stat"), "") // the folder of the lock
	// What versions up to 4.3 kept of the internal names: nothing reads it.
	put(t, filepath.Join(c.State, "dns-zone.json"), `{"enabled":true,"zone":"home.example","records":[{"domain":"nas.home.example","answer":"10.8.0.3","kind":"A"}]}`)
	put(t, filepath.Join(c.dnsDir(), "zone.conf"), "local=/home.example/\n")
	put(t, c.dnsConf(), "before\n")
	for _, slot := range pids {
		conf, file := c.dnsFiles(slot)
		put(t, file, fmt.Sprint(nobody+slot))
		put(t, filepath.Join(c.Proc, fmt.Sprint(nobody+slot), "cmdline"), "/usr/sbin/dnsmasq\x00--conf-file="+conf+"\x00")
	}
	return c
}

// answering lets a DNS server on this computer answer where dnsmasq would: no such name.
func answering(t *testing.T, c *Call) {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		for msg := make([]byte, 512); ; {
			n, from, err := conn.ReadFrom(msg)
			if err != nil {
				return
			}
			msg[2], msg[3] = 0x81, 0x83
			_, _ = conn.WriteTo(msg[:n], from)
		}
	}()
	c.DNSPort = conn.LocalAddr().(*net.UDPAddr).Port
	if _, err := c.saveServer(map[string]string{"SUBNET": "127.0.0.0/24"}); err != nil {
		t.Fatal(err)
	}
}

func put(t *testing.T, path, text string) {
	t.Helper()
	if err := writeNew(path, text, 0o600); err != nil {
		t.Fatal(err)
	}
}

func refused(t *testing.T, err error, why string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), why) {
		t.Errorf("want %q: %v", why, err)
	}
}

func TestRenderDNS(t *testing.T) {
	c := dnsCall(t)
	st := c.dnsSettings()
	st.Upstreams = []string{"9.9.9.9", "1.1.1.1#5353", "2620:fe::fe", "192.168.1.5#54", "100.64.0.9"}
	both := [2][]string{strings.Split(c.renderDNS(st, 0), "\n"), strings.Split(c.renderDNS(st, 3), "\n")}
	servers := func(lines []string) string {
		return strings.Join(slices.DeleteFunc(slices.Clone(lines), func(l string) bool { return !strings.HasPrefix(l, "server=") }), " ")
	}
	if got := servers(both[0]); got != "server=9.9.9.9 server=1.1.1.1#5353 server=2620:fe::fe server=192.168.1.5#54 server=100.64.0.9" {
		t.Error(got)
	}
	// A public server only through the link, and never one that a link cannot carry. Someone's own as it is.
	if got := servers(both[1]); got != "server=9.9.9.9@opsx3 server=1.1.1.1#5353@opsx3 server=192.168.1.5#54 server=100.64.0.9" {
		t.Error(got)
	}
	for i, want := range [][]string{
		{"port=53", "listen-address=127.0.0.1", "listen-address=10.8.0.1", "cache-size=10000", "all-servers", "no-resolv", "bind-dynamic"},
		{"port=10533", "listen-address=10.8.0.1", "cache-size=1000", "all-servers", "no-resolv", "bind-dynamic"},
	} {
		for _, line := range want {
			if !slices.Contains(both[i], line) {
				t.Errorf("%d: no %s", i, line)
			}
		}
	}
	if text := c.renderDNS(st, 0); strings.Contains(text, "zone.conf") || strings.Contains(text, "home.example") {
		t.Error("internal names are still there:", text)
	}
	if slices.Contains(both[1], "listen-address=127.0.0.1") {
		t.Error("only the main one answers this server itself")
	}
	st.Upstreams = []string{"2620:fe::fe"}
	if text := c.renderDNS(st, 3); strings.Contains(text, "server=") || strings.Contains(text, "all-servers") {
		t.Error("an exit asks an IPv6 server from here")
	}
}

func TestRenderBlocklist(t *testing.T) {
	c := dnsCall(t)
	st := c.dnsSettings()
	st.Allow = []string{"shop.example", "a.ads.example"}
	names := []string{"ads.example", "cdn.shop.example", "example", "myhome.example", "shop.example"}
	head := "# Ad blocking, from the lists in dns-settings.json (updated daily).\n"
	block := func(d string) string { return "local=/" + d + "/\naddress=/" + d + "/#\n" }
	if got, want := c.renderBlocklist(st, names), head+block("ads.example")+block("example")+block("myhome.example")+
		"server=/a.ads.example/#\nserver=/shop.example/#\n"; got != want {
		t.Error(got)
	}
	st.Blocking = false
	if got := c.renderBlocklist(st, names); got != head+"# Ad blocking is off.\n" {
		t.Error(got)
	}
}

func TestParseBlocklist(t *testing.T) {
	list := "# a comment\nads.example.com\r\n0.0.0.0 tracker.example.net two.example.net # more\n127.0.0.1 localhost localhost.localdomain\n" +
		"||adblock.example.org^\n||path.example.org^$third-party\n||x.example.org/y^\nlocal=/dnsmasq.example/\naddress=/addr.example/0.0.0.0\n" +
		"*.wild.example\nnot a domain!\nbad..example.com\nconf-file=/etc/shadow\n! remark\nUPPER.Example.COM.\nads.example.com"
	got, err := parseBlocklist(strings.NewReader(list))
	want := "ads.example.com addr.example adblock.example.org dnsmasq.example tracker.example.net two.example.net upper.example.com wild.example"
	if slices.Sort(got); err != nil || strings.Join(got, " ") != strings.Join(slices.Sorted(slices.Values(strings.Fields(want))), " ") {
		t.Error(got, err)
	}
	if _, err := parseBlocklist(io.MultiReader(strings.NewReader("a.example\n"), brokenReader{})); err != io.ErrUnexpectedEOF {
		t.Error("half a list counts as one:", err)
	}
}

type brokenReader struct{}

func (brokenReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestFetchLists(t *testing.T) {
	c := dnsCall(t)
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/a.example/list":
			fmt.Fprint(w, "ads.example\n")
		case "/a.example/moved":
			http.Redirect(w, r, "/list", http.StatusFound)
		case "/a.example/plain":
			http.Redirect(w, r, "http://a.example/list", http.StatusFound)
		case "/a.example/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		case "/a.example/none":
			fmt.Fprint(w, "<html>\n")
		case "/a.example/big":
			for line := []byte(strings.Repeat("#", 1<<20-1) + "\n"); ; {
				if _, err := w.Write(line); err != nil {
					return
				}
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer web.Close()
	c.Web = testWeb(web.URL)
	st := c.dnsSettings()
	for path, why := range map[string]string{
		"https://a.example/list": "", "https://a.example/moved": "", "https://a.example/plain": "not an https:// address",
		"http://a.example/list": "not an https:// address", "https://a.example/loop": "too many redirects",
		"https://a.example/none": "no domain names in it", "https://a.example/big": "larger than 64 MiB", "https://a.example/gone": "HTTP Error 404: Not Found",
	} {
		st.Lists = []string{path}
		failed := c.fetchLists(st)
		if why == "" {
			if len(failed) > 0 || readText(c.listFile(path)) != "ads.example\n" || st.ListsError != "" {
				t.Error(path, failed)
			}
		} else if want := path + ": " + why + " (no copy yet, nothing blocked from it)"; len(failed) != 1 || failed[0] != want || st.ListsError != want {
			t.Error(path, failed)
		}
	}
	put(t, c.listFile("https://a.example/gone"), "kept.example\n")
	st.Lists = []string{"https://a.example/gone"}
	if failed := c.fetchLists(st); !strings.HasSuffix(failed[0], "(last copy kept)") || readText(c.listFile(st.Lists[0])) != "kept.example\n" {
		t.Error(failed)
	}
}

func TestDNSServerSaveRefuses(t *testing.T) {
	c := dnsCall(t)
	for body, why := range map[string]string{
		`{"upstreams":["127.0.0.1"]}`:                              "upstream DNS server 127.0.0.1 would ask this server itself",
		`{"upstreams":["::ffff:127.0.0.1"]}`:                       "would ask this server itself",
		`{"upstreams":["0.0.0.0"]}`:                                "would ask this server itself",
		`{"upstreams":["dns.example"]}`:                            "bad upstream DNS server 'dns.example' (want an IP address, optionally #port)",
		`{"upstreams":["9.9.9.9#0"]}`:                              "bad port in '9.9.9.9#0'",
		`{"upstreams":[" "]}`:                                      "give at least one upstream DNS server",
		`{"upstreams":["fe80::1%lo\nconf-dir=tmp"]}`:               "bad upstream DNS server 'fe80::1%lo\\nconf-dir=tmp'", // would add a line
		`{"lists":["http://plain.example/list.txt"]}`:              "bad blocklist address 'http://plain.example/list.txt' (want an https:// address)",
		`{"lists":["file:///etc/shadow"]}`:                         "want an https:// address",
		`{"lists":["https://a/` + strings.Repeat("1", 501) + `"]}`: "bad blocklist address",
		`{"allow":["not a domain"]}`:                               "bad domain in the allowlist: 'not a domain'",
		`[]`:                                                       "bad JSON",
		`{`:                                                        "bad JSON",
	} {
		_, err := c.Do([]string{"dns-server-save"}, strings.NewReader(body))
		refused(t, err, why)
	}
	many := func(n int, item string) string {
		var list []string
		for i := range n {
			list = append(list, fmt.Sprintf(item, i))
		}
		return strings.Join(list, `","`)
	}
	_, err := c.Do([]string{"dns-server-save"}, strings.NewReader(`{"lists":["`+many(9, "https://a.example/%d")+`"]}`))
	refused(t, err, "at most 8 blocklists")
	_, err = c.Do([]string{"dns-server-save"}, strings.NewReader(`{"allow":["`+many(501, "a%d.example")+`"]}`))
	refused(t, err, "at most 500 allowed domains")
	if exists(c.dnsSettingsFile()) {
		t.Error("something was saved")
	}
}

// HaGeZi's lists moved. A server that has one from the old place fetches it from the new one, and another list stays as it is.
func TestTheListsMoved(t *testing.T) {
	c := dnsCall(t)
	if got := c.dnsSettings().Lists; len(got) != 1 || got[0] != hageziNow+"wildcard/pro-onlydomains.txt" {
		t.Errorf("a new server: %v", got)
	}
	if err := writeJSON(c.dnsSettingsFile(), map[string]any{"blocking": true, "nightly": true, "lists": []string{
		hageziWas + "wildcard/light-onlydomains.txt", "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts", hageziWas + "adblock/pro.txt"}}, 0o644); err != nil {
		t.Fatal(err)
	}
	st := c.dnsSettings()
	if strings.Join(st.Lists, " ") != hageziNow+"wildcard/light-onlydomains.txt https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts "+hageziNow+"adblock/pro.txt" {
		t.Errorf("%v", st.Lists)
	}
	if err := st.check(); err != nil || !c.listsMissing(st) { // so it is fetched when the server starts
		t.Errorf("%v %v", err, st.Lists)
	}
	for _, p := range listPresets {
		if strings.Contains(p.URL, "github.com/hagezi") || strings.Contains(p.URL, hageziWas) {
			t.Errorf("%s is still at the old place", p.ID)
		}
	}
}

func TestDNSChoices(t *testing.T) {
	st := dnsChoices{
		Upstreams: []string{" 9.9.9.9 ", "", "9.9.9.9", "2620:FE::FE#53", "192.168.1.5#"},
		Lists:     []string{"hagezi-light", listPresets[1].URL, "https://a.example/list.txt?x=1"},
		Allow:     []string{"Shop.Example.", "*.shop.example", "a.example"},
	}
	if err := st.check(); err != nil {
		t.Fatal(err)
	}
	want := dnsChoices{Upstreams: []string{"9.9.9.9", "2620:fe::fe#53", "192.168.1.5"},
		Lists: []string{listPresets[1].URL, "https://a.example/list.txt?x=1"}, Allow: []string{"a.example", "shop.example"}}
	if !reflect.DeepEqual(st, want) {
		t.Errorf("%+v", st)
	}
}

// Without dnsmasq nothing can be applied: the files and the settings are what they were.
func TestApplyDNSPutsBack(t *testing.T) {
	c := dnsCall(t)
	put(t, c.blocklistConf(), "# before\n")
	st := c.dnsSettings()
	if err := c.saveDNSSettings(st); err != nil {
		t.Fatal(err)
	}
	was := readText(c.dnsSettingsFile())
	for argv, why := range map[string]string{
		"dns-server-save": "dnsmasq refused the new config: dnsmasq is not installed", "dns-stats-collect": "",
		"dns-setup": "dnsmasq is not installed (package dnsmasq-base)",
	} {
		put(t, c.listFile(st.Lists[0]), "ads.example\n")
		_, err := c.Do(strings.Fields(argv), strings.NewReader(`{"upstreams":["1.1.1.1"]}`))
		if why != "" {
			refused(t, err, why)
		} else if err != nil {
			t.Error(err)
		}
		if readText(c.dnsConf()) != "before\n" || readText(c.blocklistConf()) != "# before\n" || readText(c.dnsSettingsFile()) != was {
			t.Error(argv, "left something behind")
		}
	}
}

const queries = `Dec 14 13:33:57 dnsmasq[1]: started, version 2.92 cachesize 150
Dec 14 13:33:58 dnsmasq[1]: query[A] ads.example.com from 10.8.0.2
Dec 14 13:33:58 dnsmasq[7]: query[A] example.org from 10.8.0.3
Dec 14 13:33:58 dnsmasq[1]: config ads.example.com is NODATA
Dec 14 13:33:58 dnsmasq[1]: config ads.example.com is 0.0.0.0
Dec 14 13:33:58 dnsmasq[7]: reply example.org is 203.0.113.77
Dec 14 13:33:58 dnsmasq[1]: query[A] nas.home.example from 10.8.0.2
Dec 14 13:33:58 dnsmasq[1]: config nas.home.example is 10.8.0.5
Jan  3 00:00:01 dnsmasq[1]: query[AAAA] ads.example.com from fd11::3
Jan  3 00:00:01 dnsmasq[1]: config ads.example.com is ::
`

func TestCountQueries(t *testing.T) {
	c := dnsCall(t)
	now := time.Date(2027, 1, 3, 0, 1, 0, 0, time.Local)
	n := c.loadCounts()
	for range 2 {
		if found, err := n.read(strings.NewReader(queries), now); err != nil || !found {
			t.Fatal(found, err)
		}
	}
	want := &dnsCounts{Days: map[string][2]int{"2026-12-14": {6, 2}, "2027-01-03": {2, 2}},
		Clients: map[string]map[string][2]int{"2026-12-14": {"10.8.0.2": {4, 2}, "10.8.0.3": {2, 0}}, "2027-01-03": {"fd11::3": {2, 2}}}}
	if !reflect.DeepEqual(n, want) {
		t.Errorf("%+v", n)
	}
	if found, err := n.read(strings.NewReader("Dec 14 13:33:57 dnsmasq[1]: exiting on receipt of SIGTERM\n"), now); found || err != nil {
		t.Error(found, err)
	}

	// Only counts are kept, for 31 days, and the log is empty after.
	put(t, c.queryLog(), strings.ReplaceAll(queries, "Dec 14", time.Now().Format("Jan _2")))
	old := &dnsCounts{Days: map[string][2]int{}, Clients: map[string]map[string][2]int{}}
	for i := range 40 {
		old.add(now.AddDate(-5, 0, i).Format(time.DateOnly), "10.8.0.2", 0)
	}
	if err := writeJSON(c.countsFile(), old, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := c.cmdDNSStatsCollect(nil); err != nil || !exists(c.queryLog()) || readText(c.queryLog()) != "" {
		t.Error(err)
	}
	if n := c.loadCounts(); len(n.Days) != 31 || len(n.Clients) != 31 || n.Days[time.Now().Format(time.DateOnly)][0] < 3 || strings.Contains(readText(c.countsFile()), "example") {
		t.Errorf("%+v", n)
	}
	c.out = bytes.Buffer{}
	if err := c.cmdDNSClientStats(nil); err != nil || !strings.Contains(c.out.String(), `"10.8.0.2":{"blocked":1,"queries":2}`) {
		t.Error(err, c.out.String())
	}
}

func TestDNSPID(t *testing.T) {
	c := dnsCall(t, 0, 2)
	if c.dnsPID(0) != nobody || c.dnsPID(2) != nobody+2 || c.dnsPID(1) != 0 {
		t.Error(c.dnsPID(0), c.dnsPID(2), c.dnsPID(1))
	}
	conf, _ := c.dnsFiles(0)
	for _, other := range []string{"", "nginx\x00--conf-file=" + conf + "\x00", "dnsmasq\x00--conf-file=/etc/other.conf\x00"} {
		if put(t, filepath.Join(c.Proc, fmt.Sprint(nobody), "cmdline"), other); c.dnsPID(0) != 0 {
			t.Errorf("%q is not ours", other)
		}
	}
}

func TestExitDNSState(t *testing.T) {
	st := func() *netState {
		return &netState{Exits: map[string]string{"phone": "uk", "nas": "gone"}, Links: map[string]*link{
			"uk": {Slot: 1, Pub: "K", Exit: true, Provider: "pia"}, "lan": {Slot: 2, Pub: "K", LANs: []string{"192.168.9.0/24"}, Provider: "pia"}}}
	}
	for name, x := range map[string]struct {
		pids      []int
		dns       string
		upstreams []string
		home      []string
		off       bool
		direct    []string
		want      map[string]exitDNS
	}{
		"by itself":        {pids: []int{0, 1}, direct: []string{"phone"}, want: map[string]exitDNS{"phone": {"direct", []string{}}}},
		"through it":       {pids: []int{0, 1}, want: map[string]exitDNS{"phone": {"ok", []string{}}}},
		"a public one":     {pids: []int{0, 1}, dns: "9.9.9.9", want: map[string]exitDNS{"phone": {"ok", []string{}}}},
		"not running":      {pids: []int{0}, want: map[string]exitDNS{"phone": {"down", []string{}}}},
		"only IPv6":        {pids: []int{0, 1}, upstreams: []string{"2620:fe::fe"}, want: map[string]exitDNS{"phone": {"ipv6", []string{}}}},
		"someone's own":    {pids: []int{0, 1}, upstreams: []string{"9.9.9.9", "192.168.1.5"}, want: map[string]exitDNS{"phone": {"own", []string{"192.168.1.5"}}}},
		"asks elsewhere":   {pids: []int{0, 1}, dns: "10.8.0.1, 192.168.1.1", want: map[string]exitDNS{"phone": {"device", []string{"192.168.1.1"}}}},
		"names no server":  {pids: []int{0, 1}, dns: "home.example", want: map[string]exitDNS{"phone": {"device", []string{}}}},
		"goes out here":    {pids: []int{0, 1}, home: []string{"phone"}, want: map[string]exitDNS{}},
		"DNS never set up": {off: true, want: map[string]exitDNS{"phone": {"off", []string{}}}},
	} {
		c := dnsCall(t, x.pids...)
		if x.dns != "" {
			put(t, c.profile("phone"), "[Interface]\nDNS = "+x.dns+"\n")
		}
		if x.off {
			_ = removeFile(c.dnsConf())
		}
		settings := c.dnsSettings()
		if x.upstreams != nil {
			settings.Upstreams = x.upstreams
		}
		_ = c.saveDNSSettings(settings)
		now := st()
		now.Direct = x.direct
		if got, err := c.exitDNSState(now, x.home); err != nil || !reflect.DeepEqual(got, x.want) {
			t.Error(name, got, err)
		}
	}
}

// One whose dnsmasq does not start keeps its settings, for the next try. Without an exit in use nothing is left.
func TestApplyExitDNS(t *testing.T) {
	c := dnsCall(t, 0)
	uk := func(l link) *netState {
		l.Slot, l.Pub, l.Provider = 1, "K", "pia"
		return &netState{Exits: map[string]string{"phone": "uk"}, Links: map[string]*link{"uk": &l}}
	}
	conf, _ := c.dnsFiles(1)
	if err := c.applyExitDNS(uk(link{Exit: true})); err != nil || !strings.Contains(readText(conf), "\nserver=9.9.9.9@opsx1\nserver=149.112.112.112@opsx1\n") {
		t.Error(err, readText(conf))
	}
	unused := uk(link{Exit: true})
	unused.Exits = nil
	for name, st := range map[string]*netState{
		"nobody chose it": unused, "it offers only a LAN": uk(link{LANs: []string{"192.168.9.0/24"}}), "it is gone": {Exits: map[string]string{"phone": "uk"}},
		"DNS is off": uk(link{Exit: true}),
	} {
		put(t, conf, "before")
		if name == "DNS is off" {
			_ = removeFile(c.dnsConf())
		} else {
			put(t, c.dnsConf(), "on")
		}
		if err := c.applyExitDNS(st); err != nil || exists(conf) {
			t.Error(name, err)
		}
	}
}

func TestDNSServerStatus(t *testing.T) {
	c := dnsCall(t, 0)
	answering(t, c)
	n := &dnsCounts{Days: map[string][2]int{time.Now().Format(time.DateOnly): {8, 1}}, Clients: map[string]map[string][2]int{}}
	if err := writeJSON(c.countsFile(), n, 0o644); err != nil {
		t.Fatal(err)
	}
	got := c.dnsServer()
	if got["running"] != true || got["ready"] != true || got["vpn_ip"] != "127.0.0.1" ||
		fmt.Sprint(got["stats"]) != "map[today:map[blocked:1 pct:12.5 queries:8]]" {
		t.Error(got)
	}
	_ = removeFile(filepath.Join(c.Proc, fmt.Sprint(nobody), "cmdline"))
	if got := c.dnsServer(); got["running"] != false || got["ready"] != false || got["detail"] != "the DNS service is not running" {
		t.Error(got)
	}
}
