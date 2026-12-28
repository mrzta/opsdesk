package logs

import (
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMask(t *testing.T) {
	key := strings.Repeat("A", 43) + "="
	for text, want := range map[string]string{
		"plain text":                                  "plain text",
		"key " + key + " " + key + ", x":              "key *** ***, x",
		"x" + key:                                     "x" + key,
		"token odk_abc.def end":                       "token *** end",
		"Authorization: Bearer abc":                   "Authorization: ***",
		"sent Bearer abc.def ok":                      "sent Bearer *** ok",
		"password=hunter2&x=1":                        "password=***&x=1",
		`{"api_key": "a b c", "n": 1}`:                `{"api_key": ***, "n": 1}`,
		"GET https://a.example/b?c=d&e=f done":        "GET https://a.example/b?*** done",
		"GET /i/abcdef/open":                          "GET /i/***/open",
		"/x?y /z?w":                                   "/x?*** /z?***",
		"see a.example.com/q?z=1 and why? yes":        "see a.example.com/q?*** and why? yes",
		"a\r\nb\x00c\u2028d":                          "a\nbcd",
		"Cookie: a=b; c=d\nnext":                      "Cookie: ***\nnext",
		"my.secret-word: 'x y' monkey=no turnkey: ok": "my.secret-word: *** monkey=no turnkey: ok",
	} {
		if got := Mask(text); got != want {
			t.Errorf("%q\n got %q\nwant %q", text, got, want)
		}
	}
	if got := Mask(strings.Repeat("é", 9000)); len([]rune(got)) != 2000 {
		t.Errorf("%d characters are kept", len([]rune(got)))
	}
	if got := OneLine(" a\nb\t/i/code/x ", 200); got != "a b /i/***/x" {
		t.Errorf("%q", got)
	}
}

func TestStoreKeepsOnceAndPrunes(t *testing.T) {
	s := &Store{Path: filepath.Join(t.TempDir(), "logs.db")}
	defer s.Close()
	now := 2_000_000_000.0
	lines := []Entry{
		{At: now - 5, App: "windows", Device: "pc", Level: "warn", Part: "vpn", Text: "one", Ref: "1"},
		{At: now - 9, App: "windows", Device: "pc", Level: "x", Text: "TWO password=a", Ref: "2"},
		{At: now + 9999, App: "server", Level: "error", Text: "from the future"},
		{At: now - keepSecs - 1, App: "server", Text: "too old"},
	}
	if a, r, err := s.Add(lines, now, nil); a != 4 || r != 0 || err != nil {
		t.Fatal(a, r, err)
	}
	if a, r, _ := s.Add(lines[:2], now, nil); a != 0 || r != 2 {
		t.Error("the same lines were kept twice:", a, r)
	}
	read := func(f Filter) string {
		p, err := s.List(f)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, l := range p.Lines {
			out = append(out, l.Text)
		}
		if p.More {
			out = append(out, "more")
		}
		return strings.Join(out, "|")
	}
	for want, f := range map[string]Filter{
		"from the future|one|TWO password=***": {},
		"from the future|one":                  {Level: "warn"},
		"TWO password=***":                     {Text: "two", App: "windows", Device: "pc"},
		"one|TWO password=***":                 {Before: 3},
		"from the future|TWO password=***":     {After: 1},
		"from the future|more":                 {Limit: 1},
		"one|more":                             {Limit: -1, App: "windows"},
	} {
		if got := read(f); got != want {
			t.Errorf("%+v: %s instead of %s", f, got, want)
		}
	}
	if err := s.Prune(now, 1); err != nil || read(Filter{}) != "from the future" {
		t.Error(err, read(Filter{}))
	}
	if !s.Allowed("a", rateLines, now) || s.Allowed("a", 1, now+1) || !s.Allowed("b", 1, now) || !s.Allowed("a", 1, now+rateWindow+2) {
		t.Error("the limit of one sender is wrong")
	}
}

func TestSystemLog(t *testing.T) {
	dir := t.TempDir()
	s, path := &Store{Path: filepath.Join(dir, "logs.db")}, filepath.Join(dir, "system.log")
	defer s.Close()
	write := func(text string) {
		f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.WriteString(text)
		_ = f.Close()
	}
	read := func(want int) {
		t.Helper()
		if n, err := s.ReadSystem(path, "9.9.9", 1_800_000_000); n != want || err != nil {
			t.Errorf("read %d lines, %v", n, err)
		}
	}
	read(0)
	write("2027-01-13 09:00:00,250 ERROR opsdesk.helper [-] broke\nTraceback (most recent call last):\n  File x\nValueError: no\njob x failed\nhalf")
	read(2)
	read(0)
	write(" a line\n")
	read(1)
	p, _ := s.List(Filter{Level: "warn"})
	defer log.SetOutput(os.Stderr)
	StartHelper(path, "")
	log.Print("ERROR it broke\nhere") // what the root helper writes is read as one entry
	read(1)
	if len(p.Lines) != 2 || p.Lines[1].Part != "helper" || p.Lines[1].Text != "broke\nTraceback (most recent call last):\n  File x\nValueError: no" || p.Lines[0].Part != "jobs" {
		t.Errorf("%+v", p.Lines)
	}
}
