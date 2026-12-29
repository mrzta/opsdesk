package machine

import (
	"testing"
	"time"
)

func TestADeadServerIsNoticed(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	for _, c := range []struct {
		name  string
		sends func(second int) (rx, tx uint64) // what arrived and went out by then
		dead  int                              // from this second on, 0: never
	}{
		{"it dies while a page loads", func(s int) (uint64, uint64) { return 5000, 1000 + uint64(s)*100 }, 21},
		{"it answers", func(s int) (uint64, uint64) { return 5000 + uint64(s/10)*32, 1000 + uint64(s)*5000 }, 0},
		{"nothing is sent", func(int) (uint64, uint64) { return 5000, 1000 }, 0},
		{"only keepalives, and a new handshake every two minutes", func(s int) (uint64, uint64) { return 5000 + uint64(s/120)*92, 1000 + uint64(s/25)*32 }, 0},
	} {
		var f flow
		first := 0
		for s := range 600 {
			rx, tx := c.sends(s)
			if f.dead(now.Add(time.Duration(s)*time.Second), rx, tx) && first == 0 {
				first = s
			}
		}
		if first != c.dead {
			t.Errorf("%s: dead from second %d, want %d", c.name, first, c.dead)
		}
	}
	// The PC slept for an hour while something was on its way out.
	var f flow
	f.dead(now, 1, 1)
	f.dead(now.Add(time.Second), 1, 1000)
	if f.dead(now.Add(time.Hour), 1, 2000) {
		t.Error("dead right after waking up")
	}
	// It answers again.
	for s := range 30 {
		f.dead(now.Add(time.Hour+time.Duration(s)*time.Second), 1, uint64(2000+s*100))
	}
	if f.dead(now.Add(time.Hour+31*time.Second), 2, 6000) {
		t.Error("dead although it answers")
	}
}
