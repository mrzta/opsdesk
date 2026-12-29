//go:build linux

package main

import (
	"bufio"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"wintray/internal/desk/single"
	"wintray/internal/window"
)

func TestNeverSaysProtected(t *testing.T) {
	for _, state := range []string{"connected", "off", "connecting", "blocked", "login", "ask"} {
		d := &demo{in: sample()}
		d.start(state)
		v := preview(window.BuildView(d.in))
		said := v.VPN.Title
		if v.Login != nil {
			said = v.Login.Problem
		} else if v.Ask != nil {
			said = v.Ask.Problem
		}
		if !strings.Contains(said, "Preview, no VPN") || v.VPN.Tone == "ok" {
			t.Errorf("%s: %q, tone %q", state, said, v.VPN.Tone)
		}
	}
}

func TestInvited(t *testing.T) {
	d := &demo{in: sample()}
	d.invited(&d.in, "opsdesk://join?name=anna&server=203.0.113.5")
	if l := window.BuildView(d.in).Login; l == nil || l.Server != "203.0.113.5" || l.Name != "anna" || l.Who || l.Busy || !l.Back {
		t.Errorf("got %+v", l)
	}
	d.invited(&d.in, "opsdesk://join?name=anna&server=203.0.113.5&password=x")
	if l := window.BuildView(d.in).Login; l == nil || l.Server != "" || l.Name != "" || l.Problem == "" {
		t.Errorf("a bad link: %+v", l)
	}
}

func TestOnlyOne(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s")
	first, err := single.Only(path, single.Call{})
	if err != nil || first == nil {
		t.Fatal(first, err)
	}
	defer first.Close()
	r, w := io.Pipe()
	d := &demo{in: sample(), out: w}
	go single.Answer(first, d.called)
	if second, err := single.Only(path, single.Call{Link: "opsdesk://join?name=anna&server=203.0.113.5", Token: "t1"}); second != nil || err != nil {
		t.Fatal(second, err)
	}
	lines := bufio.NewScanner(r)
	lines.Buffer(nil, 1<<20)
	if !lines.Scan() || lines.Text() != "show t1" || !lines.Scan() || !strings.Contains(lines.Text(), `"name":"anna"`) {
		t.Errorf("got %s", lines.Text())
	}
}
