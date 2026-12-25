package window

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestEveryFixedActionParses(t *testing.T) {
	examples := map[string]string{
		"ready":              `{"action":"ready"}`,
		"setup":              `{"action":"setup"}`,
		"use_vpn":            `{"action":"use_vpn"}`,
		"import_conf":        `{"action":"import_conf"}`,
		"connect":            `{"action":"connect"}`,
		"disconnect":         `{"action":"disconnect"}`,
		"check_leaks":        `{"action":"check_leaks"}`,
		"check_updates":      `{"action":"check_updates"}`,
		"restart":            `{"action":"restart"}`,
		"check_app_updates":  `{"action":"check_app_updates"}`,
		"install_app_update": `{"action":"install_app_update"}`,
		"mute_hour":          `{"action":"mute_hour"}`,
		"mute_tomorrow":      `{"action":"mute_tomorrow"}`,
		"unmute":             `{"action":"unmute"}`,
		"new_token":          `{"action":"new_token"}`,
		"check_cert":         `{"action":"check_cert"}`,
		"about":              `{"action":"about"}`,
		"disconnect_all":     `{"action":"disconnect_all"}`,
		"uninstall":          `{"action":"uninstall"}`,
		"remove_wireguard":   `{"action":"remove_wireguard"}`,
		"open_page":          `{"action":"open_page","path":"/app/devices/office-pc"}`,
		"choose_exit":        `{"action":"choose_exit","exit":"uk"}`,
		"set_dns":            `{"action":"set_dns","on":true}`,
		"set_kill":           `{"action":"set_kill","on":false}`,
		"set_startup":        `{"action":"set_startup","on":true}`,
		"set_auto_update":    `{"action":"set_auto_update","on":false}`,
		"manage":             `{"action":"manage","on":true}`,
		"install_updates":    `{"action":"install_updates","ids":["a"," b ","a"]}`,
		"cancel_power":       `{"action":"cancel_power"}`,
		"retry_server":       `{"action":"retry_server"}`,
	}
	names := ActionNames()
	if len(names) != len(examples) {
		t.Fatalf("ActionNames has %d, tests cover %d", len(names), len(examples))
	}
	for _, name := range names {
		msg, ok := examples[name]
		if !ok {
			t.Fatalf("no example for action %q", name)
		}
		a, err := ParseAction(msg)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if a.Name != name {
			t.Fatalf("%s parsed as %q", name, a.Name)
		}
	}
	a, err := ParseAction(examples["install_updates"])
	if err != nil || len(a.IDs) != 2 || a.IDs[0] != "a" || a.IDs[1] != "b" {
		t.Fatalf("ids = %v, %v", a.IDs, err)
	}
	a, _ = ParseAction(examples["choose_exit"])
	if a.Exit != "uk" {
		t.Fatalf("exit = %q", a.Exit)
	}
	a, _ = ParseAction(`{"action":"choose_exit","exit":""}`)
	if a.Exit != "" {
		t.Fatalf("empty exit refused")
	}
}

func TestBadMessagesAreDropped(t *testing.T) {
	cases := []string{
		``,
		`not json`,
		`[]`,
		`"text"`,
		`{"no":"action"}`,
		`{"action":5}`,
		`{"action":""}`,
		`{"action":"launch_missiles"}`,
		`{"action":"connect","extra":1}`,
		`{"action":"set_dns"}`,
		`{"action":"set_dns","on":"yes"}`,
		`{"action":"set_dns","on":true,"on":true}`,
		`{"action":"open_page"}`,
		`{"action":"open_page","path":"https://evil.example/"}`,
		`{"action":"open_page","path":"//evil.example/"}`,
		`{"action":"open_page","path":"/app\\..\\secret"}`,
		`{"action":"open_page","path":"/app\u0000x"}`,
		`{"action":"open_page","path":"` + "/" + strings.Repeat("a", 400) + `"}`,
		`{"action":"open_page","path":"/app","other":"x"}`,
		`{"action":"choose_exit","exit":` + string(mustJSON(strings.Repeat("x", 101))) + `}`,
		`{"action":"choose_exit","exit":"a\nb"}`,
		`{"action":"install_updates","ids":[]}`,
		`{"action":"install_updates","ids":["ok",""]}`,
		`{"action":"install_updates","ids":["ok",5]}`,
		`{"action":"install_updates","ids":` + string(mustJSON(repeatN(101))) + `}`,
		`{"action":"ready"} trailing`,
		`{"action":"ready"}{"action":"ready"}`,
		`{"action":"` + strings.Repeat("x", 5000) + `"}`,
	}
	for _, msg := range cases {
		if a, err := ParseAction(msg); err == nil {
			t.Fatalf("accepted %q as %+v", truncate(msg), a)
		}
	}
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

func repeatN(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = "id"
	}
	return out
}

func truncate(s string) string {
	if len(s) > 80 {
		return s[:80] + "..."
	}
	return s
}

func TestMessageSizeLimit(t *testing.T) {
	big := `{"action":"choose_exit","exit":"` + strings.Repeat("a", MaxMessage) + `"}`
	if _, err := ParseAction(big); err == nil {
		t.Fatal("oversized message accepted")
	}
	if MaxMessage > 8192 {
		t.Fatalf("message limit too large: %d", MaxMessage)
	}
}
