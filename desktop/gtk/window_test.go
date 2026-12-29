//go:build linux

package main

import (
	"encoding/xml"
	"errors"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"wintray/internal/window"
)

// Every part that the program asks for is in window.ui, and everything a button there sends is an action the app takes.
func TestLayout(t *testing.T) {
	ids, sent, last := map[string]bool{}, []string{}, ""
	for d, property := xml.NewDecoder(strings.NewReader(layout)), ""; ; {
		token, err := d.Token()
		if errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		switch x := token.(type) {
		case xml.StartElement:
			property = ""
			for _, a := range x.Attr {
				if a.Name.Local == "id" {
					if ids[a.Value] {
						t.Errorf("%s is there twice", a.Value)
					}
					ids[a.Value] = true
				} else if a.Name.Local == "name" && x.Name.Local == "property" {
					property = a.Value
				}
			}
		case xml.CharData:
			switch text := strings.TrimSpace(string(x)); {
			case text == "":
			case property == "action-name":
				last = text
			case property == "action-target" && last == "win.send" && text != "''":
				sent = append(sent, strings.Trim(text, "'"))
			}
		}
	}
	for _, a := range sent {
		if !slices.Contains(window.ActionNames(), a) {
			t.Errorf("window.ui sends %q, which the app refuses", a)
		}
	}
	if len(sent) < 8 {
		t.Errorf("only %d buttons found", len(sent))
	}
	uses := regexp.MustCompile(`s\.(?:part|widget|button|row|entry|list|stack|see|text|textOrNone|put|label)\("(\w+)"`)
	for _, file := range []string{"window.go", "draw.go"} {
		code, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range uses.FindAllStringSubmatch(string(code), -1) {
			if !ids[m[1]] {
				t.Errorf("%s uses %s, which window.ui does not have", file, m[1])
			}
		}
	}
}

func TestMark(t *testing.T) {
	a, b := &window.View{}, &window.View{}
	b.VPN.Data = "1 GB / 2 GB"
	if mark(a) != mark(b) {
		t.Error("bytes alone end the waiting")
	}
	b.VPN.State = "connected"
	if mark(a) == mark(b) {
		t.Error("a new state does not end the waiting")
	}
}
