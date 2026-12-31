package win

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Whatever is in the file, it is the same to the byte once our names are gone.
func TestHostsFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hosts")
	real := hostsFile
	hostsFile = func() (string, error) { return path, nil }
	defer func() { hostsFile = real }()
	e := &Engine{Log: t.Logf}
	defer func(was string) { self = was }(self)
	self = "pixel" // this PC: nobody else is pixel here
	two := map[string]string{"pixel.internal": "10.8.0.3", "lenovo.internal": "10.8.0.2"}
	for name, old := range map[string]string{
		"usual":       "# Copyright (c) Microsoft Corp.\r\n#\r\n# 127.0.0.1 localhost\r\n",
		"no end":      "127.0.0.1 a.test",
		"Unix":        "127.0.0.1 a.test\n10.0.0.1 b.test\n",
		"empty":       "",
		"other tools": "# TailscaleHostsSectionStart\r\n100.64.0.1 x\r\n# TailscaleHostsSectionEnd\r\n\r\n\r\n",
		"not English": "10.0.0.1 büro.test # für Anna\r\n",
	} {
		if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
			t.Fatal(err)
		}
		read := func() string {
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			return string(b)
		}
		for range 2 {
			if err := e.Names(two); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		}
		now := read()
		if !strings.HasPrefix(now, old) || strings.Count(now, "\r\n10.8.0.2 lenovo.internal lenovo\r\n10.8.0.3 pixel.internal\r\n") != 1 {
			t.Errorf("%s: %q", name, now)
		}
		if err := e.Names(map[string]string{"tv.internal": "10.8.0.9"}); err != nil {
			t.Fatal(err)
		}
		if now = read(); strings.Contains(now, "lenovo") || !strings.Contains(now, "\r\n10.8.0.9 tv.internal tv\r\n") {
			t.Errorf("%s, other names: %q", name, now)
		}
		if err := e.Names(nil); err != nil {
			t.Fatal(err)
		}
		if now = read(); now != old {
			t.Errorf("%s: not as before: %q", name, now)
		}
		if left, _ := filepath.Glob(path + ".*"); len(left) > 0 {
			t.Errorf("%s: %v is left", name, left)
		}
	}

	// Somebody wrote below it meanwhile, or cut our part: what is theirs stays.
	begin, end := hostsMarks()
	for in, want := range map[string]string{
		"a\r\n" + begin + "\r\n10.8.0.2 x.internal\r\n" + end + "\r\n10.0.0.1 theirs\r\n": "a\r\n10.0.0.1 theirs\r\n",
		"a\r\n" + begin + "\r\n10.8.0.2 x.internal\r\n":                                   "a\r\n",
		"a\r\n" + begin + "\r\n10.8.0.2 x.internal x\r\n10.8.0.3 y.internal\r\n":          "a\r\n", // with the word alone, as it is written now
	} {
		if got, err := withNames([]byte(in), nil); err != nil || string(got) != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	if _, err := withNames([]byte("\xff\xfea\x00"), two); err == nil {
		t.Error("changed a file in another form")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := e.Names(nil); err != nil {
		t.Error("no file, and nothing to say:", err)
	}
	if _, err := os.Stat(path); err == nil {
		t.Error("made a file for nothing")
	}
	if err := e.Names(two); err != nil {
		t.Error("no file:", err)
	}
}
