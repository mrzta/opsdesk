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
		"check_app_updates":  `{"action":"check_app_updates"}`,
		"install_app_update": `{"action":"install_app_update"}`,
		"new_token":          `{"action":"new_token"}`,
		"check_cert":         `{"action":"check_cert"}`,
		"about":              `{"action":"about"}`,
		"disconnect_all":     `{"action":"disconnect_all"}`,
		"uninstall":          `{"action":"uninstall"}`,
		"remove_wireguard":   `{"action":"remove_wireguard"}`,
		"open_app":           `{"action":"open_app"}`,
		"use_server":         `{"action":"use_server"}`,
		"other_server":       `{"action":"other_server"}`,
		"choose_exit":        `{"action":"choose_exit","exit":"uk"}`,
		"set_dns":            `{"action":"set_dns","on":true}`,
		"set_kill":           `{"action":"set_kill","on":false}`,
		"set_startup":        `{"action":"set_startup","on":true}`,
		"set_auto_update":    `{"action":"set_auto_update","on":false}`,
		"sign_in":            `{"action":"sign_in"}`,
		"login_server":       `{"action":"login_server","server":"vpn.example.com"}`,
		"login":              `{"action":"login","person":"anna","password":"ABCD-EFGH"}`,
		"login_back":         `{"action":"login_back"}`,
		"set_share":          `{"action":"set_share","on":true}`,
		"set_direct":         `{"action":"set_direct","on":true}`,
		"box":                `{"action":"box","question":"3","on":true}`,
		"answer":             `{"action":"answer","button":"main","question":"Replace the VPN on this PC?","address":"","code":""}`,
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
	a, _ := ParseAction(examples["choose_exit"])
	if a.Exit != "uk" {
		t.Fatalf("exit = %q", a.Exit)
	}
	a, _ = ParseAction(`{"action":"choose_exit","exit":""}`)
	if a.Exit != "" {
		t.Fatalf("empty exit refused")
	}
	server, _ := ParseAction(examples["login_server"])
	if a, _ = ParseAction(examples["login"]); server.Server != "vpn.example.com" || a.Person != "anna" || a.Password != "ABCD-EFGH" {
		t.Fatalf("login: %+v %+v", server, a)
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
		`{"action":"login","person":"anna"}`,
		`{"action":"login","person":"anna","password":"a\nb"}`,
		`{"action":"login","person":"` + strings.Repeat("x", 301) + `","password":"x"}`,
		`{"action":"login_server","server":5}`,
		`{"action":"set_dns","on":"yes"}`,
		`{"action":"set_dns","on":true,"on":true}`,
		`{"action":"choose_exit","exit":` + string(mustJSON(strings.Repeat("x", 101))) + `}`,
		`{"action":"choose_exit","exit":"a\nb"}`,
		`{"action":"open_app","path":"/app"}`,
		`{"action":"open_page","path":"/app"}`,
		`{"action":"install_updates","ids":["a"]}`,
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
