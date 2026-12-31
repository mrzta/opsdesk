package core

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/mrzta/opsdesk/internal/config"
)

// namesHelper is the root helper as far as names go.
type namesHelper struct {
	own    map[string]string
	ending string
	alone  bool
	given  map[string]any
	each   string // the devices reach each other
	shared bool   // the lenovo shares 192.168.1.0/24 with the pixel
	broken bool   // the firewall can not be changed
	did    []string
	mu     sync.Mutex
}

func (h *namesHelper) Call(_ context.Context, argv []string, body []byte) ([]byte, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.did = append(h.did, strings.Join(argv, " "))
	switch argv[0] {
	case "net-status":
		return json.Marshal(map[string]any{"wg_subnet": "10.8.0.0/24", "own_names": h.own, "c2c_source": h.each, "ending": h.ending, "ending_alone": h.alone})
	case "server-settings":
		return []byte(`{"host":"tv-box.example.com"}`), nil
	case "snapshot":
		return []byte(`{"clients":[{"name":"LENOVO","ip":"10.8.0.2","enabled":true},{"name":"pixel","ip":"10.8.0.3","enabled":true},{"name":"LENOVO-2","ip":"10.8.0.4","enabled":true},` +
			`{"name":"tv_box","ip":"10.8.0.5","enabled":true},{"name":"old","ip":"10.8.0.6","enabled":false}]}`), nil
	case "names-set":
		if h.broken {
			return nil, errors.New("iptables failed")
		}
		h.given = nil
		_ = json.Unmarshal(body, &h.given)
		if ending, there := h.given["ending"].(string); there {
			h.ending, h.alone = ending, h.given["alone"] == true
		}
		if own, there := h.given["own"].(map[string]any); there {
			h.own = map[string]string{}
			for k, v := range own {
				h.own[k] = str(v)
			}
		}
	}
	nodes := []any{}
	if h.shared {
		nodes = append(nodes, map[string]any{"name": "LENOVO", "lans": []string{"192.168.1.0/24"}, "for": []string{"pixel"}})
	}
	return json.Marshal(map[string]any{"nodes": nodes})
}

func TestNamesOfDevices(t *testing.T) {
	ctx, dir := context.Background(), t.TempDir()
	h := &namesHelper{own: map[string]string{}}
	op := NewOpContext(config.Config{State: dir, ActionLog: filepath.Join(dir, "actions.log")}, h)
	for device, e := range map[string][2]string{"LENOVO": {"anna", "LENOVO (anna)"}, "pixel": {"anna", "Anna's Pixel 9"}, "LENOVO-2": {"bob", "LENOVO (bob)"}, "old": {"anna", ""}} {
		if err := op.Meta.Set(device, func(m map[string]any) { m["person"], m["display_name"] = e[0], e[1] }); err != nil {
			t.Fatal(err)
		}
	}
	if err := op.tellNames(ctx, newNames{}); err != nil {
		t.Fatal(err)
	}
	text := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	if got := text(h.given); got != `{"names":{"anna-s-pixel-9":"10.8.0.3","lenovo":"10.8.0.2","lenovo-2":"10.8.0.4","old":"10.8.0.6","tv-box":"10.8.0.5"},`+
		`"reach":{"LENOVO":["?","pixel","old"],"old":["?","LENOVO","pixel"],"pixel":["?","LENOVO","old"]}}` {
		t.Error(got)
	}

	// Nobody chose an ending: there are only addresses, and nothing can be named.
	plain, err := op.namesFor(ctx, "pixel")
	if err != nil || len(plain) != 1 || plain[0]["name"] != "" || plain[0]["address"] != "10.8.0.2" || plain[0]["device"] != "LENOVO" {
		t.Errorf("without an ending: %v %v", plain, err)
	}
	if _, self, err := op.namesAnd(ctx, "pixel"); err != nil || self != "" {
		t.Errorf("a name for itself without an ending: %q %v", self, err)
	}
	if rows, err := clientRows(ctx, op, false, op.nowSecs()); err != nil || rows[0]["host"] != "" {
		t.Errorf("a name was made up: %v %v", rows[0]["host"], err)
	}
	if _, err := setName(ctx, op, nameSetInput{Name: "printer", Address: "192.168.1.20"}); err == nil || err.(*OpError).Code != "no_ending" {
		t.Error("a name without an ending:", err)
	}
	if _, err := setEnding(ctx, op, endingInput{Ending: "Internal."}); err != nil || h.ending != "internal" || !h.alone {
		t.Error(err, h.ending, h.alone)
	}

	// A device is told what the others call it, and that is not among the names of the others.
	op.dropState("net")
	others, self, err := op.namesAnd(ctx, "pixel")
	if err != nil || self != "anna-s-pixel-9.internal" {
		t.Errorf("its own name: %q %v", self, err)
	}
	for _, o := range others { // whose it is and whether it is there: an app shows the devices as a list
		if _, whose := o["person"].(string); o["device"] != nil && (!whose || o["online"] == nil) {
			t.Errorf("a device without its owner or its state: %v", o)
		}
	}
	for _, o := range others {
		if o["name"] == self {
			t.Errorf("it is among the others: %v", others)
		}
	}
	if _, self, err := op.namesAnd(ctx, "nobody"); err != nil || self != "" {
		t.Errorf("a name for a device that is not there: %q %v", self, err)
	}

	// By hand: only a private address, and never the name of a device.
	set := func(name, address string) string {
		op.dropState("net")
		_, err := setName(ctx, op, nameSetInput{Name: name, Address: address})
		if err != nil {
			return err.(*OpError).Code
		}
		return ""
	}
	for _, x := range [][3]string{{"Printer.internal", "192.168.1.20", ""}, {"nas", "10.8.0.3", ""}, {"far", "172.20.0.5", ""}, {"google.com", "192.168.1.2", "invalid_name"},
		{"a b", "192.168.1.2", "invalid_name"}, {"localhost", "192.168.1.2", "invalid_name"}, {"bank", "8.8.8.8", "invalid_address"}, {"x", "fd00::1", "invalid_address"},
		{"x", "printer", "invalid_address"}, {"lenovo", "192.168.1.2", "name_taken"}} {
		if got := set(x[0], x[1]); got != x[2] {
			t.Errorf("%s at %s: %q, not %q", x[0], x[1], got, x[2])
		}
	}
	if len(h.own) != 3 || h.own["printer"] != "192.168.1.20" {
		t.Error(h.own)
	}

	names := func(device string) string {
		t.Helper()
		op.dropState("net", "links")
		got, err := op.namesFor(ctx, device)
		if err != nil {
			t.Fatal(err)
		}
		out := []string{}
		for _, n := range got {
			out = append(out, str(n["name"])+"="+str(n["address"]))
		}
		slices.Sort(out)
		return strings.Join(out, " ")
	}
	const pixel, lenovo = "anna-s-pixel-9.internal=10.8.0.3", "lenovo.internal=10.8.0.2"
	for device, want := range map[string]string{"pixel": lenovo, "LENOVO": pixel + " nas.internal=10.8.0.3", "LENOVO-2": "", "tv_box": ""} {
		if got := names(device); got != want {
			t.Errorf("%s: %q, not %q", device, got, want)
		}
	}
	h.shared = true
	if err := op.keepOffer("LENOVO", &offer{Net: "192.168.1.0/24", Key: "K", State: "on"}); err != nil {
		t.Fatal(err)
	}
	const printer = " printer.internal=192.168.1.20"
	for device, want := range map[string]string{"pixel": lenovo + printer, "LENOVO": pixel + " nas.internal=10.8.0.3" + printer, "LENOVO-2": ""} {
		if got := names(device); got != want {
			t.Errorf("shared, %s: %q, not %q", device, got, want)
		}
	}
	h.each = "app"
	if got := names("tv_box"); !strings.Contains(got, "lenovo-2.internal") || !strings.Contains(got, pixel) || strings.Contains(got, "printer") || strings.Contains(got, "tv-box") {
		t.Errorf("devices reach each other: %q", got)
	}
	op.dropState("net")
	if _, err := removeName(ctx, op, nameInput{Name: "nas"}); err != nil || h.own["nas"] != "" || len(h.own) != 2 {
		t.Error(err, h.own)
	}
	if _, err := removeName(ctx, op, nameInput{Name: "nas"}); err == nil {
		t.Error("removed twice")
	}
}

func TestEndings(t *testing.T) {
	for in, want := range map[string]string{"": "", " VPN.Example.COM. ": "vpn.example.com", "*.home.lab": "home.lab +", "internal": "internal +", "lan": "lan +", "home.arpa": "home.arpa +",
		"example.com": "example.com", "example.co.uk": "example.co.uk", "homelab": "homelab +", "a.b.c.example.org": "a.b.c.example.org", "me.github.io": "me.github.io"} {
		got, alone, err := goodEnding(in)
		if alone {
			got += " +"
		}
		if err != nil || got != want && !(in == "" && got == "") {
			t.Errorf("%q: %q %v, not %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"com", "co.uk", "uk", "github.io", "local", "home.local", "localhost", "x.invalid", "arpa", "in-addr.arpa", "a b", "x/y", "x\nserver=/#/1.2.3.4", "10.0.0.1", "-a.com", "a..b",
		"ä.example", strings.Repeat("a.", 60) + "example"} {
		if got, _, err := goodEnding(bad); err == nil {
			t.Errorf("took %q as %q", bad, got)
		}
	}
	// In a domain of one's own the address of the server is nobody else's, and what is public there is said.
	clients := []map[string]any{{"name": "us"}, {"name": "www"}}
	if got := hostNames(clients, nil, nil, "example.com", "US.example.com"); got["us"] != "us-2" || got["www"] != "www" {
		t.Error(got)
	}
	ask := func(_ context.Context, name string) ([]netip.Addr, error) {
		if name == "www.example.com." {
			return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
		}
		return nil, errors.New("no such host")
	}
	if got := clashes(context.Background(), []string{"us-2.example.com", "www.example.com"}, ask); len(got) != 1 || got[0] != (clash{"www.example.com", "192.0.2.1"}) {
		t.Error(got)
	}
}
