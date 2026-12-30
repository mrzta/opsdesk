package update

import (
	"testing"
	"time"
)

func TestAVersionWaitsADay(t *testing.T) {
	start := time.Unix(1_800_000_000, 0)
	look := func(version, sum string, h float64) Source {
		return Source{Version: version, Sum: sum, At: start.Add(time.Duration(h * float64(time.Hour)))}
	}
	var s Seen
	if s.Ripe(Source{}) || s.Ripe(look("4.16.0", "a", 0)) {
		t.Fatal("ripe before it was seen")
	}
	s = s.Note(look("4.16.0", "a", 0))
	for h, want := range map[float64]bool{0: false, 1: false, 23.9: false, 24: true, 900: true} {
		if got := s.Note(look("4.16.0", "a", h)).Ripe(look("4.16.0", "a", h)); got != want {
			t.Errorf("after %v hours: %v", h, got)
		}
	}
	for name, now := range map[string]Source{
		"another version":                 look("4.17.0", "a", 900),
		"another file, the same version":  look("4.16.0", "b", 900),
		"a page that does not say when":   {Version: "4.16.0", Sum: "a"},
		"a version without a checksum":    look("4.16.0", "", 900),
		"nothing newer":                   {},
		"a time before it was first seen": look("4.16.0", "a", -1),
	} {
		if s.Ripe(now) || s.Note(now).Ripe(now) {
			t.Error("ripe: " + name)
		}
	}
	// One that comes later waits by itself, and so does the one before when the later one was taken back. So does one that was away and is back.
	bad := s.Note(look("99.0.0", "x", 30))
	if bad.Ripe(look("99.0.0", "x", 53)) || !bad.Ripe(look("99.0.0", "x", 54)) || bad.Note(look("4.16.0", "a", 40)).Ripe(look("4.16.0", "a", 41)) {
		t.Error("the wait of one version counts for another")
	}
	if back := s.Note(Source{}).Note(look("4.16.0", "a", 30)); back.Ripe(look("4.16.0", "a", 53)) || !back.Ripe(look("4.16.0", "a", 54)) {
		t.Errorf("taken back, published again, and %+v", back)
	}
	// A time that ran ahead does not hold an update for ever.
	ahead := s.Note(look("4.16.0", "b", 24*365))
	if again := ahead.Note(look("4.16.0", "b", 1)); again.At != start.Add(time.Hour).Unix() || !again.Ripe(look("4.16.0", "b", 25)) {
		t.Errorf("held for ever: %+v", again)
	}
}
