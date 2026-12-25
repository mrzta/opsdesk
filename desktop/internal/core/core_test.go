package core

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"wintray/brand"
)

func TestLevelOf(t *testing.T) {
	ok := Status{Health: Health{State: "ok"}}
	cases := []struct {
		name string
		u    Update
		want Level
	}{
		{"connecting is unknown", Update{Link: Connecting, Status: &ok}, Unknown},
		{"offline is unknown", Update{Link: Offline, Status: &ok}, Unknown},
		{"refused is unknown", Update{Link: Refused, Status: &ok}, Unknown},
		{"live nil status is unknown", Update{Link: Live}, Unknown},
		{"healthy needs only ok and nothing open", Update{Link: Live, Status: &ok}, Healthy},
		{"health down is critical", Update{Link: Live, Status: &Status{Health: Health{State: "down"}}}, Critical},
		{
			"critical alert is critical",
			Update{Link: Live, Status: &Status{Health: Health{State: "ok"}, Alerts: []Alert{{ID: "a", Severity: "critical"}}}},
			Critical,
		},
		{
			"health down wins over missing",
			Update{Link: Live, Status: &Status{Health: Health{State: "down"}, Missing: []string{"alerts"}}},
			Critical,
		},
		{"health warn is warning", Update{Link: Live, Status: &Status{Health: Health{State: "warn"}}}, Warning},
		{
			"warning alert is warning",
			Update{Link: Live, Status: &Status{Health: Health{State: "ok"}, Alerts: []Alert{{ID: "a", Severity: "warning"}}}},
			Warning,
		},
		{
			"info alert is still an open alert",
			Update{Link: Live, Status: &Status{Health: Health{State: "ok"}, Alerts: []Alert{{ID: "a", Severity: "info"}}}},
			Warning,
		},
		{"anything missing is warning", Update{Link: Live, Status: &Status{Health: Health{State: "ok"}, Missing: []string{"exits"}}}, Warning},
		{"unknown health is never healthy", Update{Link: Live, Status: &Status{Health: Health{State: "unknown"}}}, Warning},
		{"empty health state is never healthy", Update{Link: Live, Status: &Status{}}, Warning},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := LevelOf(tc.u); got != tc.want {
				t.Fatalf("LevelOf = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestNews(t *testing.T) {
	a := Alert{ID: "a", Severity: "warning", Title: "A"}
	b := Alert{ID: "b", Severity: "critical", Title: "B"}
	c := Alert{ID: "c", Severity: "info", Title: "C"}
	live := func(alerts ...Alert) Update {
		return Update{Link: Live, Status: &Status{Alerts: alerts}}
	}
	var n News
	if got := n.Fresh(live(a)); len(got) != 0 {
		t.Fatalf("already open alert at start notified: %+v", got)
	}
	if got := n.Fresh(live(a)); len(got) != 0 {
		t.Fatalf("same alert notified again: %+v", got)
	}
	got := n.Fresh(live(a, b))
	if len(got) != 1 || got[0].ID != "b" {
		t.Fatalf("new alert not returned once: %+v", got)
	}
	if got := n.Fresh(live(a, b)); len(got) != 0 {
		t.Fatalf("still-open alert notified again: %+v", got)
	}
	if got := n.Fresh(live(b)); len(got) != 0 {
		t.Fatalf("closing an alert is not news: %+v", got)
	}
	// Offline updates carry the last status and must not change what News knows.
	if got := n.Fresh(Update{Link: Offline, Status: &Status{Alerts: []Alert{a, c}}}); len(got) != 0 {
		t.Fatalf("offline update notified: %+v", got)
	}
	if got := n.Fresh(live(b, c)); len(got) != 1 || got[0].ID != "c" {
		t.Fatalf("alert opened during offline was lost: %+v", got)
	}
	if got := n.Fresh(live(b, c, a)); len(got) != 1 || got[0].ID != "a" {
		t.Fatalf("alert reopened after closing was not news again: %+v", got)
	}
}

func TestBackoffWait(t *testing.T) {
	oldMin, oldMax := minBackoff, maxBackoff
	defer func() { minBackoff, maxBackoff = oldMin, oldMax }()
	minBackoff, maxBackoff = time.Second, 5*time.Minute
	for f := 1; f <= 20; f++ {
		d := backoffWait(f)
		if d < minBackoff || d > maxBackoff {
			t.Fatalf("backoffWait(%d) = %v, outside [%v, %v]", f, d, minBackoff, maxBackoff)
		}
	}
	if d := backoffWait(1); d < time.Second || d > 1500*time.Millisecond {
		t.Fatalf("first wait = %v, want 1s..1.5s", d)
	}
	if d := backoffWait(2); d < 2*time.Second || d > 3*time.Second {
		t.Fatalf("second wait = %v, want 2s..3s", d)
	}
	if d := backoffWait(20); d != 5*time.Minute {
		t.Fatalf("capped wait = %v, want 5m", d)
	}
}

func TestRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	if d, ok := retryAfterValue("30", now); !ok || d != 30*time.Second {
		t.Fatalf("seconds: %v %v", d, ok)
	}
	if d, ok := retryAfterValue("-2", now); !ok || d != 0 {
		t.Fatalf("negative: %v %v", d, ok)
	}
	date := now.Add(90 * time.Second).Format(http.TimeFormat)
	if d, ok := retryAfterValue(date, now); !ok || d < 89*time.Second || d > 90*time.Second {
		t.Fatalf("http date: %v %v", d, ok)
	}
	if _, ok := retryAfterValue("not a time", now); ok {
		t.Fatal("garbage parsed")
	}
	if _, ok := retryAfterValue("", now); ok {
		t.Fatal("empty parsed")
	}
}

func TestPageURL(t *testing.T) {
	good := []struct{ addr, path, want string }{
		{"server.example", "/app/alerts/1", "https://server.example/app/alerts/1"},
		{"https://Server.Example:8443/", "/app/devices/a%20b", "https://server.example:8443/app/devices/a%20b"},
		{"https://[::1]:443", "/app", "https://[::1]/app"},
		{"server.example", "/app?x=1#top", "https://server.example/app?x=1#top"},
	}
	for _, tc := range good {
		got, err := PageURL(tc.addr, tc.path)
		if err != nil || got != tc.want {
			t.Fatalf("PageURL(%q, %q) = %q, %v; want %q", tc.addr, tc.path, got, err, tc.want)
		}
	}
	bad := []struct{ addr, path string }{
		{"http://server.example", "/app"},
		{"https://server.example/path", "/app"},
		{"server.example", "https://evil.example/app"},
		{"server.example", "//evil.example/app"},
		{"server.example", "/\\evil.example/app"},
		{"server.example", "relative"},
		{"server.example", ""},
		{"server.example", "/app\r\nX: y"},
		{"server.example", "/app\\bad"},
		{"server.example", "javascript:alert(1)"},
	}
	for _, tc := range bad {
		if got, err := PageURL(tc.addr, tc.path); err == nil {
			t.Fatalf("PageURL(%q, %q) = %q, want error", tc.addr, tc.path, got)
		}
	}
}

func TestSettingsRoundTrip(t *testing.T) {
	t.Setenv("APPDATA", t.TempDir())
	missing, err := LoadSettings()
	if err != nil || missing != (Settings{}) {
		t.Fatalf("first-run load = %+v, %v", missing, err)
	}
	s := Settings{Address: "https://server.example:8443", PinSHA256: "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99", Scheme: "slate"}
	if err := SaveSettings(s); err != nil {
		t.Fatal(err)
	}
	got, err := LoadSettings()
	if err != nil || got != s {
		t.Fatalf("load = %+v, %v; want %+v", got, err, s)
	}
	path := filepath.Join(os.Getenv("APPDATA"), brand.This.Folder, "tray.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), s.Address) || strings.Contains(string(data), "odk_") {
		t.Fatalf("unexpected tray.json contents: %s", data)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("tray.json mode = %o, want 600", info.Mode().Perm())
		}
	}
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSettings(); err == nil {
		t.Fatal("damaged settings loaded without error")
	}
}

func TestVaultMemory(t *testing.T) {
	v := NewVault()
	tok, err := v.Load("https://server.example")
	if err != nil || tok != "" {
		t.Fatalf("empty load = %q, %v", tok, err)
	}
	if err := v.Save("https://server.example/", "odk_secret_value"); err != nil {
		t.Fatal(err)
	}
	if tok, err := v.Load("server.example"); err != nil || tok != "odk_secret_value" {
		t.Fatalf("load = %q, %v", tok, err)
	}
	if err := v.Save("https://server.example", "odk_second"); err != nil {
		t.Fatal(err)
	}
	if tok, err := v.Load("https://server.example"); err != nil || tok != "odk_second" {
		t.Fatalf("overwritten load = %q, %v", tok, err)
	}
	if err := v.Delete("https://server.example"); err != nil {
		t.Fatal(err)
	}
	if tok, err := v.Load("https://server.example"); err != nil || tok != "" {
		t.Fatalf("deleted load = %q, %v", tok, err)
	}
	if err := v.Delete("https://server.example"); err != nil {
		t.Fatalf("delete of missing = %v", err)
	}
}

func TestCertErrorText(t *testing.T) {
	e := &CertError{SHA256: "AA:BB", Err: errors.New("unknown authority")}
	if !strings.Contains(e.Error(), "AA:BB") || errors.Unwrap(e) == nil {
		t.Fatalf("CertError text/unwrap: %q", e.Error())
	}
}
