package core

import (
	"context"
	"encoding/json"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mrzta/opsdesk/internal/config"
	"github.com/mrzta/opsdesk/internal/helper"
	"github.com/mrzta/opsdesk/internal/people"
)

// anna has the LENOVO, the pixel and an old one, bob the LENOVO-2, and the tv_box is nobody's.
func reachWorld(t *testing.T) (OpContext, *namesHelper) {
	t.Helper()
	dir := t.TempDir()
	h := &namesHelper{own: map[string]string{"printer": "192.168.1.20"}, ending: "home.lab", alone: true}
	op := NewOpContext(config.Config{State: dir, ActionLog: filepath.Join(dir, "actions.log")}, h)
	for _, name := range []string{"anna", "bob"} {
		if _, err := op.People.Add(name); err != nil {
			t.Fatal(err)
		}
	}
	for device, person := range map[string]string{"LENOVO": "anna", "pixel": "anna", "old": "anna", "LENOVO-2": "bob"} {
		if err := op.Meta.Set(device, func(e map[string]any) { e["person"] = person }); err != nil {
			t.Fatal(err)
		}
	}
	return op, h
}

func (h *namesHelper) told(device string) string {
	given, _ := h.given["reach"].(map[string]any)
	list, there := given[device]
	if !there {
		return "-"
	}
	return strings.Join(texts(list), " ")
}

func TestReachIsOffByDefault(t *testing.T) {
	ctx := context.Background()
	op, h := reachWorld(t)
	if err := op.tellNames(ctx, newNames{}); err != nil {
		t.Fatal(err)
	}
	for device, want := range map[string]string{"LENOVO": "? pixel old", "LENOVO-2": "-", "tv_box": "-"} {
		if got := h.told(device); got != want {
			t.Errorf("%s: %q, not %q", device, got, want)
		}
	}
	snap, _ := op.Snapshot(ctx)
	clients := rows(snap["clients"])
	known, _ := op.Meta.Devices(ctx, snap, false)
	r, err := op.rules(ctx, clients, known)
	if err != nil || r.row("pixel")["mode"] != "" || r.row("pixel")["from"] != "" {
		t.Error(err, r.row("pixel"))
	}
}

func TestRulesForDevicesAndPeople(t *testing.T) {
	ctx := context.Background()
	op, h := reachWorld(t)
	device := func(in reachInput) {
		t.Helper()
		if _, err := reachDevice(ctx, op, in); err != nil {
			t.Fatal(err)
		}
	}
	person := func(in reachInput) {
		t.Helper()
		if _, err := reachPerson(ctx, op, in); err != nil {
			t.Fatal(err)
		}
	}
	check := func(when string, want map[string]string) {
		t.Helper()
		for name, words := range want {
			if got := h.told(name); got != words {
				t.Errorf("%s: %s %q, not %q", when, name, got, words)
			}
		}
	}
	device(reachInput{Name: "tv_box", Mode: "none"})
	check("a guest", map[string]string{"tv_box": "", "LENOVO": "? pixel old", "LENOVO-2": "-"})
	device(reachInput{Name: "tv_box", Mode: "own", LAN: true}) // it is nobody's, so there are none
	check("nobody's own", map[string]string{"tv_box": "@lan"})
	device(reachInput{Name: "tv_box", Mode: "some", Devices: []string{"LENOVO"}, People: []string{" Bob "}})
	check("chosen ones", map[string]string{"tv_box": "LENOVO LENOVO-2"})
	person(reachInput{Name: "Anna", Mode: "none"})
	check("a person", map[string]string{"pixel": "", "LENOVO": "", "old": "", "LENOVO-2": "-"})
	device(reachInput{Name: "pixel", Mode: "all"})
	check("a device of theirs with its own", map[string]string{"pixel": "* @lan", "LENOVO": ""})
	person(reachInput{Name: "anna", Mode: "some", Devices: []string{"tv_box"}})
	check("theirs, and one more", map[string]string{"LENOVO": "old pixel tv_box", "pixel": "* @lan"})
	device(reachInput{Name: "pixel", Mode: ""})
	person(reachInput{Name: "anna", Mode: ""})
	device(reachInput{Name: "tv_box", Mode: ""})
	check("all taken away again", map[string]string{"LENOVO": "? pixel old", "pixel": "? LENOVO old", "tv_box": "-"})

	for what, in := range map[string]reachInput{
		"no such device": {Name: "nobody", Mode: "none"}, "no such rule": {Name: "pixel", Mode: "most"}, "nothing chosen": {Name: "pixel", Mode: "some"},
		"to no such device": {Name: "pixel", Mode: "some", Devices: []string{"nobody"}}, "to no such person": {Name: "pixel", Mode: "some", People: []string{"carl"}},
	} {
		if _, err := reachDevice(ctx, op, in); err == nil {
			t.Error(what, "was taken")
		}
	}
	if _, err := reachPerson(ctx, op, reachInput{Name: "carl", Mode: "none"}); err == nil {
		t.Error("a rule for nobody")
	}
}

// The page never shows a rule that the firewall does not have.
func TestARuleThatCanNotBeKeptIsTakenBack(t *testing.T) {
	ctx := context.Background()
	op, h := reachWorld(t)
	if _, err := reachDevice(ctx, op, reachInput{Name: "pixel", Mode: "own"}); err != nil {
		t.Fatal(err)
	}
	h.broken = true
	if _, err := reachDevice(ctx, op, reachInput{Name: "pixel", Mode: "none"}); err == nil || ownRule(op.Meta.Load()["pixel"]).Mode != "own" {
		t.Error("the old rule is not back:", err, op.Meta.Load()["pixel"]["reach"])
	}
	if _, err := reachDevice(ctx, op, reachInput{Name: "LENOVO", Mode: "none"}); err == nil || op.Meta.Load()["LENOVO"]["reach"] != nil {
		t.Error("a rule stays that is not kept:", err)
	}
	if _, err := reachPerson(ctx, op, reachInput{Name: "bob", Mode: "none"}); err == nil {
		t.Error("no error")
	} else if p, _ := op.People.Find("bob"); p.Reach != nil {
		t.Error("the rule of a person stays")
	}
	if _, err := belongs(ctx, op, belongsInput{Name: "tv_box", Person: "bob"}); err == nil || op.Meta.Load()["tv_box"]["person"] != nil {
		t.Error("it became bob's:", err)
	}
	// A new device with a rule: none at all, instead of one that reaches more than it may.
	h.did = nil
	if _, err := addClient(ctx, op, addInput{Name: "fresh", Profile: "full", Reach: "none"}); err == nil || !slices.Contains(h.did, "remove fresh") {
		t.Error("it stays:", err, h.did)
	}
}

func TestWhatFollowsTheRules(t *testing.T) {
	ctx := context.Background()
	op, h := reachWorld(t)
	h.each, h.shared = "app", true // all devices reach each other, and the LENOVO shares its network with the pixel
	seen := func(device string) string {
		t.Helper()
		op.dropState("net")
		names, err := op.namesFor(ctx, device)
		if err != nil {
			t.Fatal(err)
		}
		networks, err := op.deviceNetworks(ctx, device)
		if err != nil {
			t.Fatal(err)
		}
		out := []string{}
		for _, n := range names {
			out = append(out, strings.TrimSuffix(str(n["name"]), ".home.lab"))
		}
		slices.Sort(out)
		return strings.Join(append(out, networks[1:]...), " ")
	}
	if got := seen("pixel"); got != "lenovo lenovo-2 printer tv-box 192.168.0.0/23" {
		t.Errorf("without a rule: %q", got)
	}
	for _, x := range []struct {
		in   reachInput
		want string
	}{
		{reachInput{Mode: "none"}, ""},
		{reachInput{Mode: "some", Devices: []string{"tv_box"}}, "lenovo printer tv-box 192.168.0.0/23"}, // the own ones are always in it
		{reachInput{Mode: "all"}, "lenovo lenovo-2 printer tv-box 192.168.0.0/23"},
	} {
		x.in.Name = "pixel"
		if _, err := reachDevice(ctx, op, x.in); err != nil {
			t.Fatal(err)
		}
		if got := seen("pixel"); got != x.want {
			t.Errorf("%s: %q, not %q", x.in.Mode, got, x.want)
		}
	}
}

// Whoever is gone is taken out of every rule: a later one with that name is somebody else.
func TestRulesForgetWhoIsGone(t *testing.T) {
	ctx := context.Background()
	op, h := reachWorld(t)
	rule := &people.Reach{Mode: "some", Devices: []string{"tv_box", "gone"}, People: []string{"bob", "carl"}}
	if err := op.Meta.Set("pixel", func(e map[string]any) { setRule(e, rule) }); err != nil {
		t.Fatal(err)
	}
	if err := op.People.Change("bob", func(p *people.Person) error { p.Reach = rule; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := op.tellNames(ctx, newNames{}); err != nil {
		t.Fatal(err)
	}
	p, _ := op.People.Find("bob")
	for what, got := range map[string]*people.Reach{"pixel": ownRule(op.Meta.Load()["pixel"]), "bob": p.Reach} {
		if text, _ := json.Marshal(got); string(text) != `{"mode":"some","devices":["tv_box"],"people":["bob"]}` {
			t.Errorf("%s: %s", what, text)
		}
	}
	if got := h.told("LENOVO-2"); got != "tv_box" {
		t.Errorf("bob: %q", got)
	}
}

func TestWhoseADeviceIs(t *testing.T) {
	ctx := context.Background()
	op, h := reachWorld(t)
	if err := op.Meta.Set("pixel", func(e map[string]any) { e["machine"] = "m1" }); err != nil {
		t.Fatal(err)
	}
	if _, err := belongs(ctx, op, belongsInput{Name: "tv_box", Person: "Anna"}); err != nil || h.told("tv_box") != "? LENOVO pixel old" || h.told("LENOVO") != "? pixel tv_box old" {
		t.Error(err, h.told("tv_box"), h.told("LENOVO"))
	}
	if _, err := belongs(ctx, op, belongsInput{Name: "tv_box"}); err != nil || h.told("tv_box") != "-" {
		t.Error(err, h.told("tv_box"))
	}
	if _, err := belongs(ctx, op, belongsInput{Name: "pixel", Person: "bob"}); err == nil {
		t.Error("a phone on which anna signed in became bob's")
	}
	if err := op.People.Change("bob", func(p *people.Person) error { p.Off = true; return nil }); err != nil {
		t.Fatal(err)
	}
	for _, person := range []string{"bob", "carl"} {
		if _, err := belongs(ctx, op, belongsInput{Name: "tv_box", Person: person}); err == nil {
			t.Error("given to", person)
		}
	}
}

// A PC that gets a new key stays the same device, also for somebody who looks at the devices halfway.
func TestANewKeyKeepsTheRule(t *testing.T) {
	ctx := context.Background()
	op, h := reachWorld(t)
	if err := op.Meta.Set("tv_box", func(e map[string]any) { e["pubkey"], e["tunnel"] = "OLD", "full" }); err != nil {
		t.Fatal(err)
	}
	if _, err := reachDevice(ctx, op, reachInput{Name: "tv_box", Mode: "none"}); err != nil {
		t.Fatal(err)
	}
	// The page looks twice with the new key. One that had asked before the change comes after that, and changes nothing.
	for _, now := range []struct{ key, was, saved string }{{"NEW", "OLD OLDER", "NEW"}, {"NEW", "OLD OLDER", "NEW"}, {"OLD", "OLDER", "NEW"}, {"NEWEST", "NEW OLD", "NEWEST"}} {
		tunnel := "" // the profile is only read for a device that is not known
		if same, _ := follow(op.Meta.Load()["tv_box"], now.key, now.was); !same {
			tunnel = "full"
		}
		err := op.Meta.Set("tv_box", func(e map[string]any) {
			after, _ := settled(maps.Clone(e), "tv_box", now.key, now.was, tunnel)
			clear(e)
			maps.Copy(e, after)
		})
		if e := op.Meta.Load()["tv_box"]; err != nil || ownRule(e) == nil || ownRule(e).Mode != "none" || e["pubkey"] != now.saved {
			t.Errorf("%v: %+v %v", now, e, err)
		}
	}
	// A version before 4.16 stopped between telling the helper and noting it.
	if e, _ := settled(map[string]any{"pubkey": "A", "next_pubkey": "B", "person": "anna"}, "x", "B", "", "full"); e["person"] != "anna" || e["pubkey"] != "B" || e["next_pubkey"] != nil {
		t.Errorf("%+v", e)
	}
	if e, _ := settled(map[string]any{"pubkey": "A", "next_pubkey": "B", "person": "anna"}, "x", "C", "", "full"); e["person"] != nil {
		t.Errorf("another device: %+v", e)
	}
	if e, _ := settled(op.Meta.Load()["tv_box"], "tv_box", "OTHER", "ANOTHER", "full"); ownRule(e) != nil {
		t.Error("another device got its rule")
	}
	if h.told("tv_box") != "" {
		t.Error(h.told("tv_box"))
	}
}

// The app of a guest is not told which other devices there are.
func TestAnAppHearsOnlyWhatItsDeviceReaches(t *testing.T) {
	ctx := context.Background()
	op, _ := reachWorld(t)
	seen := func(device string) string {
		out := map[string]any{
			"devices": []map[string]any{{"id": "LENOVO"}, {"id": "pixel"}, {"id": "tv_box"}},
			"exits":   map[string]any{"nodes": []map[string]any{{"name": "PIA", "exit": true}, {"name": "LENOVO", "exit": false}}, "devices": map[string]any{"pixel": "PIA", "tv_box": "PIA"}},
		}
		op.onlyReached(ctx, device, out)
		text, _ := json.Marshal(out)
		return string(text)
	}
	if got := seen("tv_box"); strings.Count(got, `"id"`) != 3 || !strings.Contains(got, `{"exit":false,"name":"LENOVO"}`) {
		t.Error("without a rule something is missing:", got)
	}
	if _, err := reachDevice(ctx, op, reachInput{Name: "tv_box", Mode: "none"}); err != nil {
		t.Fatal(err)
	}
	if got := seen("tv_box"); got != `{"devices":[{"id":"tv_box"}],"exits":{"devices":{"tv_box":"PIA"},"nodes":[{"exit":true,"name":"PIA"}]}}` {
		t.Error("a guest is told:", got)
	}
	if got := seen("pixel"); strings.Count(got, `"id"`) != 3 {
		t.Error("the others lost something:", got)
	}
}

// Two at once: the firewall ends with the newest rule, whoever comes last.
func TestTheNewestRuleWins(t *testing.T) {
	ctx := context.Background()
	op, h := reachWorld(t)
	for i := range 20 {
		mode := []string{"none", ""}[i%2]
		var all sync.WaitGroup
		all.Go(func() { op.followNames(ctx) })
		all.Go(func() {
			if _, err := reachDevice(ctx, op, reachInput{Name: "tv_box", Mode: mode}); err != nil {
				t.Error(err)
			}
		})
		all.Go(func() { op.followNames(ctx) })
		all.Wait()
		if want := map[string]string{"none": "", "": "-"}[mode]; h.told("tv_box") != want {
			t.Fatalf("round %d: %q, not %q", i, h.told("tv_box"), want)
		}
	}
}

// profiles answers for the profile of any device.
type profiles struct{}

func (profiles) Call(_ context.Context, argv []string, _ []byte) ([]byte, error) {
	if argv[0] == "conf" {
		return []byte("[Peer]\nAllowedIPs = 0.0.0.0/0\n"), nil
	}
	return []byte(`{"split_allowed":"10.8.0.0/24"}`), nil
}

// A look that was asked for before a device was added can arrive after its person was noted. It knows nothing of that device, and takes nothing away.
func TestAnOldListTakesNothingAway(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := NewMeta(filepath.Join(t.TempDir(), "clients.json"), helper.NewCachedClient(profiles{}))
		list := func(devices ...string) map[string]any {
			all := []any{}
			for _, d := range devices {
				name, key, _ := strings.Cut(d, " ")
				all = append(all, map[string]any{"name": name, "pubkey": key})
			}
			return map[string]any{"clients": all, askedAt: time.Now()}
		}
		annas := func(when string, want bool) {
			t.Helper()
			if e := m.Load()["pixel"]; (e["person"] == "anna") != want {
				t.Errorf("%s: %v", when, e)
			}
		}
		add := func(key string) {
			if err := m.Added("pixel", "full", key, map[string]any{"person": "anna"}); err != nil {
				t.Fatal(err)
			}
		}
		without := list("old A")
		time.Sleep(3 * time.Second)
		add("B")
		m.Devices(t.Context(), without, true)
		annas("the list is from before it was added", true)
		time.Sleep(3 * time.Second)
		with := list("old A", "pixel B")
		m.Devices(t.Context(), with, true)
		annas("it is listed", true)

		// Another one gets the name, and the list with the one before comes last.
		time.Sleep(3 * time.Second)
		m.Forget("pixel")
		add("C")
		m.Devices(t.Context(), with, true)
		annas("the list has the one before", true)
		if e := m.Load()["pixel"]; e["pubkey"] != "C" {
			t.Error(e)
		}
		time.Sleep(3 * time.Second)
		m.Devices(t.Context(), list("old A", "pixel C"), true)
		annas("it is listed again", true)

		// Something else than this program changed it, or took it away.
		time.Sleep(3 * time.Second)
		m.Devices(t.Context(), list("old A", "pixel D"), true)
		annas("another device with its name", false)
		time.Sleep(3 * time.Second)
		if m.Devices(t.Context(), list("old A"), true); m.Load()["pixel"] != nil || m.Load()["old"] == nil {
			t.Error("one that is gone is still known", m.Load())
		}
		if err := m.Added("pixel", "full", "E", nil); err != nil || m.Load()["pixel"]["person"] != nil {
			e := m.Load()["pixel"]
			t.Error("a new device has the person of one before", e)
		}
	})
}
