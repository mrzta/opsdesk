package bridge

import (
	"strings"
	"testing"
	"time"
)

func TestParseMessage(t *testing.T) {
	good := []struct {
		raw  string
		want Message
	}{
		{`{"action":"note","id":"a:1","title":"Disk full","body":"Check /","open":"#/m/web-1","urgent":true}`,
			Message{Action: "note", ID: "a:1", Title: "Disk full", Body: "Check /", Open: "#/m/web-1", Urgent: true}},
		{`{"action":"note","id":"b","title":"","body":"","open":"#/","urgent":false}`,
			Message{Action: "note", ID: "b", Title: "", Body: "", Open: "#/", Urgent: false}},
		{`{"action":"unote","id":"a:1"}`, Message{Action: "unote", ID: "a:1"}},
		{`{"action":"busy","on":true}`, Message{Action: "busy", On: true}},
		{`{"action":"busy","on":false}`, Message{Action: "busy", On: false}},
		{`{"action":"update","do":"state"}`, Message{Action: "update", Do: "state"}},
		{`{"action":"update","do":"check"}`, Message{Action: "update", Do: "check"}},
		{`{"action":"update","do":"install"}`, Message{Action: "update", Do: "install"}},
		{`{"action":"vpn"}`, Message{Action: "vpn"}},
		{`{"action":"vpn","open":"pc"}`, Message{Action: "vpn", Open: "pc"}},
		{`{"action":"vpn","open":"away"}`, Message{Action: "vpn", Open: "away"}},
		{`{"action":"session","on":true}`, Message{Action: "session", On: true}},
		{`{"action":"session","on":false}`, Message{Action: "session", On: false}},
		{`{"action":"offline","on":true}`, Message{Action: "offline", On: true}},
		{`{"action":"offline","on":false}`, Message{Action: "offline", On: false}},
		{`{"action":"scheme","id":"ocean"}`, Message{Action: "scheme", Scheme: "ocean"}},
	}
	for _, c := range good {
		got, err := ParseMessage(c.raw)
		if err != nil || got != c.want {
			t.Errorf("ParseMessage(%q) = %+v, %v; want %+v", c.raw, got, err, c.want)
		}
	}
	longTitle := strings.Repeat("t", MaxTitle+1)
	longBody := strings.Repeat("b", MaxBody+1)
	longID := strings.Repeat("i", MaxID+1)
	longPlace := "#/m/" + strings.Repeat("p", maxPlaceID+1)
	bad := []string{
		``, `not json`, `[]`, `"text"`, `{"action":"note"`,
		`{"action":"unknown","id":"a"}`, `{"action":5}`, `{"id":"a"}`,
		`{"action":"note","id":"a","title":"t","body":"b","open":"#/","urgent":false} trailing`,
		`{"action":"note","id":"a","title":"t","body":"b","open":"#/","urgent":false,"extra":1}`,
		`{"action":"note","id":"a","title":"t","body":"b","open":"#/","urgent":false,"urgent":true}`,
		`{"action":"note","id":"a","title":"t","body":"b","open":"#/","urgent":false,"id":"b"}`,
		`{"action":"note","id":"a","title":"t","body":"b","open":"#/"}`,
		`{"action":"note","id":"","title":"t","body":"b","open":"#/","urgent":false}`,
		`{"action":"note","id":5,"title":"t","body":"b","open":"#/","urgent":false}`,
		`{"action":"note","id":"a","title":null,"body":"b","open":"#/","urgent":false}`,
		`{"action":"note","id":"a","title":"t","body":5,"open":"#/","urgent":false}`,
		`{"action":"note","id":"a","title":"t","body":"b","open":"#/updates","urgent":false}`,
		`{"action":"note","id":"a","title":"t","body":"b","open":"#/m/..","urgent":false}`,
		`{"action":"note","id":"a","title":"t","body":"b","open":"#/m/a b","urgent":false}`,
		`{"action":"note","id":"a","title":"t","body":"b","open":"#/","urgent":"true"}`,
		`{"action":"note","id":"a","title":"t","body":"b","open":"#/","urgent":1}`,
		`{"action":"note","id":"a","title":"t","body":"b","open":"#/","urgent":null}`,
		`{"action":"note","id":"a","title":"` + longTitle + `","body":"b","open":"#/","urgent":false}`,
		`{"action":"note","id":"a","title":"t","body":"` + longBody + `","open":"#/","urgent":false}`,
		`{"action":"note","id":"` + longID + `","title":"t","body":"b","open":"#/","urgent":false}`,
		`{"action":"note","id":"a","title":"t","body":"b","open":"` + longPlace + `","urgent":false}`,
		`{"action":"note","id":"a","title":"t","body":"b","open":"#/","urgent":false` + strings.Repeat(" ", MaxMessage) + `}`,
		`{"action":"unote","id":""}`, `{"action":"unote","id":5}`, `{"action":"unote"}`,
		`{"action":"unote","id":"a","extra":1}`, `{"action":"unote","id":"a","id":"b"}`,
		`{"action":"busy"}`, `{"action":"busy","on":true,"extra":1}`,
		`{"action":"busy","on":1}`, `{"action":"busy","on":"true"}`,
		`{"action":"update"}`, `{"action":"update","do":"run"}`, `{"action":"update","go":"check"}`,
		`{"action":"update","do":"install","version":"9.9.9"}`, `{"action":"update","do":true}`,
		`{"action":"busy","on":null}`, `{"action":"busy","on":true,"on":false}`,
		`{"action":"vpn","x":1}`, `{"action":"vpn","vpn":true}`,
		`{"action":"vpn","open":"vpn"}`, `{"action":"vpn","open":"server"}`,
		`{"action":"vpn","open":true}`, `{"action":"vpn","open":"pc","x":1}`,
		`{"action":"session"}`, `{"action":"session","on":1}`, `{"action":"session","on":"true"}`,
		`{"action":"session","on":true,"x":1}`, `{"action":"session","on":null}`,
		`{"action":"offline"}`, `{"action":"offline","on":1}`, `{"action":"offline","on":"true"}`,
		`{"action":"offline","on":true,"x":1}`, `{"action":"offline","on":null}`,
		`{"action":"scheme"}`, `{"action":"scheme","id":"neon"}`, `{"action":"scheme","id":"Ocean"}`,
		`{"action":"scheme","id":5}`, `{"action":"scheme","id":"ocean","x":1}`, `{"action":"scheme","id":""}`,
	}
	for _, raw := range bad {
		if got, err := ParseMessage(raw); err == nil {
			t.Errorf("ParseMessage(%q) accepted as %+v", raw, got)
		}
	}
}

func TestAllowedSource(t *testing.T) {
	const origin = "https://opsdesk.example.com:8090"
	cases := []struct {
		origin, source string
		want           bool
	}{
		{origin, "https://opsdesk.example.com:8090/desktop/", true},
		{origin, "https://opsdesk.example.com:8090/desktop/#/m/web-1", true},
		{origin, "https://OPSDESK.example.com:8090/desktop/index.html", true},
		{origin, "https://opsdesk.example.com:8090/desktop/assets/app.js", true},
		{origin, "https://opsdesk.example.com:8090/login", false},
		{origin, "https://opsdesk.example.com:8090/login/", false},
		{origin, "https://opsdesk.example.com:8090/app", false},
		{origin, "https://opsdesk.example.com:8090/", false},
		{origin, "https://opsdesk.example.com:8090/desktop", false},
		{origin, "https://opsdesk.example.com:8090/desktop/../login", false},
		{origin, "https://opsdesk.example.com:8090/desktop/%2e%2e/login", false},
		{origin, "https://opsdesk.example.com:8091/desktop/", false},
		{origin, "http://opsdesk.example.com:8090/desktop/", false},
		{origin, "https://user@opsdesk.example.com:8090/desktop/", false},
		{origin, "https://start.opsdesk-app/", false},
		{"", "https://opsdesk.example.com:8090/desktop/", false},
		{"http://opsdesk.example.com:8090", "http://opsdesk.example.com:8090/desktop/", false},
	}
	for _, c := range cases {
		if got := AllowedSource(c.origin, c.source); got != c.want {
			t.Errorf("AllowedSource(%q, %q) = %v, want %v", c.origin, c.source, got, c.want)
		}
	}
}

func TestParseArgs(t *testing.T) {
	const scheme = "opsdesk-preview"
	const good = scheme + ":open?to=%23%2Fm%2Fweb-1"
	cases := []struct {
		args       []string
		place      string
		background bool
	}{
		{[]string{"app.exe"}, "", false},
		{[]string{"app.exe", good}, "#/m/web-1", false},
		{[]string{"app.exe", "--background"}, "", true},
		{[]string{"app.exe", "--background", good}, "", false},
		{[]string{"app.exe", good, "extra"}, "", false},
		{[]string{"app.exe", "--other"}, "", false},
		{[]string{"app.exe", "opsdesk-preview:open?to=%23%2Fupdates"}, "", false},
		{[]string{"app.exe", "opsdesk-preview:open?to=%23%2F"}, "#/", false},
		{[]string{"app.exe", "other:open?to=%23%2F"}, "", false},
	}
	for _, c := range cases {
		place, background := ParseArgs(c.args, scheme)
		if place != c.place || background != c.background {
			t.Errorf("ParseArgs(%q) = %q, %v; want %q, %v", c.args, place, background, c.place, c.background)
		}
	}
}

func TestHandover(t *testing.T) {
	const scheme = "opsdesk-preview"
	data, ok := HandoverData("#/m/web-1", scheme)
	if !ok {
		t.Fatal("could not encode hand-over")
	}
	if place, ok := ParseHandover(HandoverType, data, scheme); !ok || place != "#/m/web-1" {
		t.Fatalf("ParseHandover valid = %q, %v", place, ok)
	}
	if _, ok := HandoverData("#/updates", scheme); ok {
		t.Fatal("invalid place encoded")
	}
	bad := []struct {
		kind uintptr
		data []byte
	}{
		{HandoverType + 1, data},
		{0, data},
		{HandoverType, nil},
		{HandoverType, []byte{}},
		{HandoverType, []byte("not an address")},
		{HandoverType, []byte("opsdesk-preview:open?to=%23%2Fm%2Fa\x00")},
		{HandoverType, []byte("opsdesk-preview:open?to=%23%2Fm%2Fa\xff")},
		{HandoverType, []byte(strings.Repeat("a", MaxHandover+1))},
		{HandoverType, append(append([]byte{}, data...), []byte("&x=1")...)},
	}
	for _, c := range bad {
		if place, ok := ParseHandover(c.kind, c.data, scheme); ok {
			t.Errorf("ParseHandover(%d, %q) accepted as %q", c.kind, c.data, place)
		}
	}
	if _, ok := ParseHandover(HandoverType, data, "other-scheme"); ok {
		t.Fatal("wrong scheme accepted")
	}
	if _, ok := ParseHandover(HandoverType, data, ""); ok {
		t.Fatal("empty scheme accepted")
	}
}

func TestLimiter(t *testing.T) {
	var l Limiter
	start := time.Unix(1000, 0)
	for i := 0; i < 10; i++ {
		if !l.Allow(start.Add(time.Duration(i) * time.Second)) {
			t.Fatalf("note %d refused", i+1)
		}
	}
	if l.Allow(start.Add(10 * time.Second)) {
		t.Fatal("11th note in a minute allowed")
	}
	if !l.Allow(start.Add(61 * time.Second)) {
		t.Fatal("note after the minute refused")
	}
}
