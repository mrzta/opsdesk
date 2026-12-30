package update

import (
	"testing"
	"time"
)

func TestAVersionWaitsADay(t *testing.T) {
	start := time.Unix(1_800_000_000, 0)
	at := func(h float64) time.Time { return start.Add(time.Duration(h * float64(time.Hour))) }
	var s Seen
	if s.Ripe("", at(0)) || s.Ripe("4.16.0", at(0)) {
		t.Fatal("ripe before it was seen")
	}
	s = s.Note("4.16.0", at(0))
	for h, want := range map[float64]bool{0: false, 1: false, 23.9: false, 24: true, 900: true} {
		if got := s.Note("4.16.0", at(h)).Ripe("4.16.0", at(h)); got != want {
			t.Errorf("after %v hours: %v", h, got)
		}
	}
	if s.Ripe("4.17.0", at(900)) {
		t.Error("another version is ripe with it")
	}
	// One that comes later waits by itself, and so does the one before when the later one was taken back.
	bad := s.Note("99.0.0", at(30))
	if bad.Ripe("99.0.0", at(53)) || !bad.Ripe("99.0.0", at(54)) || bad.Note("4.16.0", at(40)).Ripe("4.16.0", at(41)) {
		t.Error("the wait of one version counts for another")
	}
	// A clock that ran ahead does not hold an update for ever, and none that was set back makes it early.
	ahead := Seen{Version: "4.16.0", At: at(24 * 365).Unix()}
	if ahead.Ripe("4.16.0", at(1)) {
		t.Error("ripe before its time")
	}
	if again := ahead.Note("4.16.0", at(1)); again.At != at(1).Unix() || !again.Ripe("4.16.0", at(25)) {
		t.Errorf("held for ever: %+v", again)
	}
}
