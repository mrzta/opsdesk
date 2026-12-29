package root

import (
	"slices"
	"strings"
	"testing"
)

func (c *Call) told(t *testing.T, line, body string) error {
	t.Helper()
	_, err := c.Do(strings.Fields(line), strings.NewReader(body))
	return err
}

// The names are only ours, and only for addresses of private networks: they can never send anybody to another website.
func TestNames(t *testing.T) {
	c, k := directCall(t)
	set := func(body string) {
		t.Helper()
		if err := c.told(t, "names-set", body); err != nil {
			t.Fatal(err)
		}
	}
	k.must(t, c, "exit-direct phone uk")
	k.guard = []string{phoneIP}
	// Nobody chose an ending: there are no names, and none is made up.
	set(`{"names":{"lenovo":"10.8.0.3","pixel":"10.8.0.2"},"own":{"printer":"192.168.1.20"}}`)
	if got := readText(c.namesFile()); strings.Contains(got, "10.8.0") || strings.Contains(got, "lenovo") || !exists(c.endingFile()) || readText(c.endingFile()) != "" {
		t.Errorf("names without an ending: %q", got)
	}
	set(`{"names":{"lenovo":"10.8.0.3","pixel":"10.8.0.2"},"ending":"vpn.home.example"}`) // somebody's domain: the rest of it is still asked there
	if got := readText(c.namesFile()); !strings.Contains(got, "10.8.0.3 lenovo.vpn.home.example lenovo\n") || readText(c.endingFile()) != "" {
		t.Errorf("%q %q", got, readText(c.endingFile()))
	}
	set(`{"names":{"lenovo":"10.8.0.3","pixel":"10.8.0.2"},"ending":"internal","alone":true}`)
	if got := readText(c.endingFile()); got != "server=/internal/\n" {
		t.Errorf("%q", got)
	}
	want := "10.8.0.3 lenovo.internal lenovo\n10.8.0.2 pixel.internal pixel\n192.168.1.20 printer.internal printer\n"
	if got := readText(c.namesFile()); !strings.HasSuffix(got, "overwritten.\n"+want) {
		t.Errorf("%q", got)
	}
	set(`{"names":{"lenovo":"10.8.0.3","printer":"10.8.0.4"}}`) // what a person wrote stays, and comes first
	if got := readText(c.namesFile()); !strings.Contains(got, "192.168.1.20 printer.internal") || strings.Contains(got, "10.8.0.4") || strings.Contains(got, "pixel") {
		t.Errorf("%q", got)
	}
	before := readText(c.namesFile())
	for _, bad := range []string{`{"names":{"google.com":"10.8.0.3"}}`, `{"names":{"bank":"8.8.8.8"}}`, `{"names":{"x\nserver=/#/1.2.3.4":"10.8.0.3"}}`, `{"own":{"localhost":"10.8.0.3"}}`,
		`{"names":{"Lenovo":"10.8.0.3"}}`, `{"names":{},"ending":"a b"}`, `{"names":{},"ending":"x/\nserver=/#/1.2.3.4"}`, `{"names":{},"ending":".com"}`, `{"names":{},"ending":"10.0.0.1"}`, `{"names":{"a":"fd00::1"}}`, `{"names":{"a":"10.8.0.3 evil.com"}}`, `{"names":{"-a":"10.8.0.3"}}`, `{"names":{"":"10.8.0.3"}}`} {
		if c.told(t, "names-set", bad) == nil || readText(c.namesFile()) != before {
			t.Errorf("took %s: %q", bad, readText(c.namesFile()))
		}
	}
	for _, slot := range []int{0, 3} {
		if text := c.renderDNS(c.dnsSettings(), slot); !strings.Contains(text, "\naddn-hosts="+c.namesFile()+"\nservers-file="+c.endingFile()+"\n") {
			t.Errorf("slot %d: our names are asked elsewhere:\n%s", slot, text)
		}
	}
	if len(k.leaked) > 0 {
		t.Error(k.leaked)
	}
}

// The devices of one person reach each other, and nobody else's do.
func TestOwnDevicesReachEachOther(t *testing.T) {
	const outside, port = "10.30.1.7", "3389"
	c, k := directCall(t)
	k.must(t, c, "net-apply")
	reaches := func(from, to string) bool {
		return k.through("filter FORWARD", packet{from: from, to: to, out: "wg0", port: port}) == "ACCEPT"
	}
	if reaches(phoneIP, nasIP) {
		t.Fatal("before anybody said that they belong together")
	}
	k.must(t, c, "exit-direct phone uk "+outside)
	k.must(t, c, "exit-direct nas uk")
	k.guard = []string{phoneIP, nasIP}
	together := `{"names":{},"reach":{"phone":["nas","gone"],"nas":["phone"]}}`
	if err := c.told(t, "names-set", together); err != nil {
		t.Fatal(err)
	}
	if got := c.loadNet().Reach; len(got) != 2 || !slices.Equal(got["phone"], []string{"nas"}) {
		t.Fatal(got)
	}
	for _, x := range []struct {
		from, to string
		want     bool
	}{{phoneIP, nasIP, true}, {nasIP, phoneIP, true}, {outside, nasIP, true}, {"10.8.0.9", nasIP, false}, {phoneIP, "10.8.0.9", false}, {outside, "10.8.0.9", false}} {
		if reaches(x.from, x.to) != x.want {
			t.Errorf("%s to %s: %v", x.from, x.to, !x.want)
		}
	}
	for _, ip := range []string{phoneIP, nasIP, outside} {
		if got := k.through("filter FORWARD", packet{from: ip, to: "192.0.2.1", out: "eth0", port: "443"}); got != "DROP" {
			t.Errorf("the internet of %s: %q", ip, got)
		}
	}
	calls := k.calls
	if err := c.told(t, "names-set", together); err != nil || k.calls > calls+1 {
		t.Errorf("the same again: %v, %d commands", err, k.calls-calls)
	}
	k.must(t, c, "net-apply")
	k.guard = []string{phoneIP}
	k.must(t, c, "exit-set nas uk")
	if !reaches(phoneIP, nasIP) {
		t.Error("another choice of exit, and they no longer reach each other")
	}
	k.must(t, c, "remove nas")
	if got := c.loadNet().Reach; reaches(phoneIP, nasIP) || len(got) != 1 || len(got["phone"]) != 0 {
		t.Error("removed, and still reached:", got)
	}
	if len(k.leaked) > 0 {
		t.Error(k.leaked)
	}
}
