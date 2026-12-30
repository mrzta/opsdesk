package ui

import (
	"net"
	"strings"
	"testing"
	"time"

	"wintray/internal/window"
)

// Anything on a PC can open a link with this app. No server hears from the PC before the person said yes.
func TestALinkIsAQuestionFirst(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	came := make(chan struct{}, 16)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			came <- struct{}{}
			c.Close()
		}
	}()
	at, token := l.Addr().String(), strings.Repeat("A", 43)
	start := func(link string) *app {
		a := &app{do: make(chan func(), 1024)}
		a.invited(link)
		return a
	}
	quiet := func(what string) {
		t.Helper()
		select {
		case <-came:
			t.Errorf("%s: the server was contacted", what)
		case <-time.After(300 * time.Millisecond):
		}
	}
	for _, link := range []string{at, "https://" + at, "https://" + at + "/setup?token=x", "https://" + at + "/i/short", "https://" + at + "/i/" + token + "?a=b"} {
		if a := start(link); a.login.Problem == "" || a.login.Busy || len(a.boxes) > 0 {
			t.Errorf("%s: %q, busy %v, %d questions", link, a.login.Problem, a.login.Busy, len(a.boxes))
		}
		quiet(link)
	}
	if a := start("opsdesk://join?server=" + at + "&name=anna"); a.login.Busy || len(a.boxes) > 0 {
		t.Error("a link that only fills the page in does more")
	}
	quiet("opsdesk:")

	a := start("https://" + at + "/i/" + token)
	if len(a.boxes) != 1 || !strings.Contains(a.boxes[0].view.Text, at) {
		t.Fatalf("no question: %+v", a.boxes)
	}
	quiet("before the answer")
	a.act(window.Action{Name: "box", Question: a.boxes[0].view.ID})
	quiet("after no")
	a = start("https://" + at + "/i/" + token)
	a.act(window.Action{Name: "box", Question: a.boxes[0].view.ID, On: true})
	select {
	case <-came:
	case <-time.After(10 * time.Second):
		t.Error("after yes nothing happens")
	}
}
