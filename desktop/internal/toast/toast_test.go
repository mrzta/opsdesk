package toast

import (
	"encoding/xml"
	"io"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestParseLaunch(t *testing.T) {
	long := strings.Repeat("a", maxPlace)
	for _, c := range []struct{ arg, want string }{
		{address("opsdesk", "#/"), "#/"},
		{address("opsdesk", "#/pc"), "#/pc"},
		{address("opsdesk", "#/m/web-1.a_b:c"), "#/m/web-1.a_b:c"},
		{"OpsDesk:open?to=%23%2Fm%2Fx", "#/m/x"},
		{address("opsdesk", "#/m/"+long), "#/m/" + long},
		{address("opsdesk", "#/anything"), "#/"}, // never a dead click
		{"opsdesk:open?to=%23%2Fm%2F" + long + "a", ""},
		{"opsdesk:open?to=%23%2Fupdates", ""},
		{"opsdesk:open?to=%23%2Fm%2F..", ""},
		{"opsdesk:open?to=%23%2Fm%2Fa%2Frestart", ""},
		{"opsdesk:open?to=%23%2F&do=restart", ""},
		{"opsdesk:open?to=#/", ""},
		{"opsdesk:open?to=%2", ""},
		{"opsdesk:run?to=%23%2F", ""},
		{"other:open?to=%23%2F", ""},
		{"opsdesk:open?to=%23%2F" + strings.Repeat(" ", maxLaunch), ""},
		{"", ""},
	} {
		got, ok := ParseLaunch(c.arg, "opsdesk")
		if got != c.want || ok != (c.want != "") {
			t.Errorf("ParseLaunch(%q) = %q, %v; want %q", c.arg, got, ok, c.want)
		}
	}
}

func TestDocument(t *testing.T) {
	app := App{Name: "OpsDesk", Scheme: "opsdesk"}
	for _, c := range []struct {
		note      Note
		has, lack []string
	}{
		{Note{Title: "<a&\"b>\x00\x1b", Body: "one\ntwo\xff", Open: "#/m/7"},
			[]string{"&lt;a&amp;&#34;b&gt;</text>", "<text>one two</text>", `launch="opsdesk:open?to=%23%2Fm%2F7"`},
			[]string{"scenario", "duration", "<actions>", "<audio"}},
		{Note{Urgent: true, Silent: true},
			[]string{`duration="long"`, "<text>OpsDesk</text>", `silent="true"`},
			[]string{"scenario"}},
		{Note{Urgent: true, Buttons: []Button{{"", "#/"}, {"1", "#/"}, {"2", "#/"}, {"3", "#/"}, {"4", "#/"}}},
			[]string{`scenario="reminder"`, `content="3"`},
			[]string{`content="4"`, `content=""`, "duration"}},
	} {
		got := document(app, c.note)
		for d := xml.NewDecoder(strings.NewReader(got)); ; {
			if _, err := d.Token(); err == io.EOF {
				break
			} else if err != nil {
				t.Fatalf("not XML: %v: %s", err, got)
			}
		}
		for _, s := range c.has {
			if !strings.Contains(got, s) {
				t.Errorf("%s lacks %s", got, s)
			}
		}
		for _, s := range c.lack {
			if strings.Contains(got, s) {
				t.Errorf("%s should not have %s", got, s)
			}
		}
	}
}

func TestLimitsAndKeys(t *testing.T) {
	if got := clean(strings.Repeat("é", 500), maxBody); utf8.RuneCountInString(got) != maxBody || !utf8.ValidString(got) {
		t.Errorf("body cut to %d runes", utf8.RuneCountInString(got))
	}
	if key("alert:12") != "alert:12" || key("") != "" || group("") != "general" {
		t.Error("plain ids must stay")
	}
	long, odd := key(strings.Repeat("x", maxKey+1)), key("a b")
	if len(long) > maxKey || !strings.HasPrefix(long, "h~") || !strings.HasPrefix(odd, "h~") || long == odd {
		t.Errorf("hashed keys: %q %q", long, odd)
	}
	for _, scheme := range []string{"https", "a", `x\y`, "Ops"} {
		if checkScheme(App{Scheme: scheme}) == nil {
			t.Errorf("scheme %q accepted", scheme)
		}
	}
	if checkID(App{ID: `a\b`}) == nil {
		t.Error("id with a backslash accepted")
	}
}
