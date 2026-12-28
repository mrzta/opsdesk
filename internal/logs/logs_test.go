package logs

import (
	"strings"
	"testing"
	"time"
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

func TestWrite(t *testing.T) {
	var out strings.Builder
	s := &sink{out: &out, name: "opsdesk", last: map[string]time.Time{}}
	for _, line := range []string{"slow", "slow", "INFO not shown", "http: TLS handshake error from x", "NOTICE a start", "ERROR it broke at /i/code with token=abc\nhere"} {
		_, _ = s.Write([]byte(line + "\n"))
	}
	var got []string
	for line := range strings.Lines(out.String()) {
		got = append(got, strings.TrimSpace(line[min(len(line), 24):]))
	}
	if want := "WARNING opsdesk [-] slow|INFO opsdesk [-] a start|ERROR opsdesk [-] it broke at /i/*** with token=***|"; strings.Join(got, "|") != want || !strings.HasSuffix(out.String(), "\n  here\n") {
		t.Errorf("%s", out.String())
	}
}
