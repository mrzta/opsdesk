package core

import (
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mrzta/opsdesk/internal/config"
)

// namesHelper is the root helper as far as names go.
type namesHelper struct {
	own    map[string]string
	given  map[string]any
	each   string // the devices reach each other
	shared bool   // the lenovo shares 192.168.1.0/24 with the pixel
}

func (h *namesHelper) Call(_ context.Context, argv []string, body []byte) ([]byte, error) {
	switch argv[0] {
	case "net-status":
		return json.Marshal(map[string]any{"wg_subnet": "10.8.0.0/24", "own_names": h.own, "c2c_source": h.each})
	case "snapshot":
		return []byte(`{"clients":[{"name":"LENOVO","ip":"10.8.0.2","enabled":true},{"name":"pixel","ip":"10.8.0.3","enabled":true},{"name":"LENOVO-2","ip":"10.8.0.4","enabled":true},` +
			`{"name":"tv_box","ip":"10.8.0.5","enabled":true},{"name":"old","ip":"10.8.0.6","enabled":false}]}`), nil
	case "names-set":
		h.given = nil
		_ = json.Unmarshal(body, &h.given)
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
	if err := op.tellNames(ctx, nil); err != nil {
		t.Fatal(err)
	}
	text := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	if got := text(h.given); got != `{"groups":[["LENOVO","pixel","old"]],"names":{"anna-s-pixel-9":"10.8.0.3","lenovo":"10.8.0.2","lenovo-2":"10.8.0.4","old":"10.8.0.6","tv-box":"10.8.0.5"}}` {
		t.Error(got)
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
