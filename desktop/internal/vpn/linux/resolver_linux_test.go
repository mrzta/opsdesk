package linux

import (
	"errors"
	"testing"
	"time"
)

// systemd-resolved that runs without its name on D-Bus is started again, and not again and again.
func TestWakeTheResolver(t *testing.T) {
	now := time.Now()
	clock := func() time.Time { return now }
	var last time.Time
	restarts, there := 0, false
	has := func() bool { return there }
	restart := func() error { restarts++; return nil }
	comes := func() { there = true } // it has its name a moment after it started

	// It has its name: nothing is done.
	there = true
	if wake(has, restart, &last, clock, comes) || restarts != 0 {
		t.Fatalf("restarted one that works: %d", restarts)
	}
	// Without its name it is started again, and then it is there.
	there = false
	if !wake(has, restart, &last, clock, comes) || restarts != 1 {
		t.Fatalf("not started again: %d", restarts)
	}
	// It does not come back: tried once, and not again within the minute, so that a PC without it is not kept busy.
	there = false
	now = now.Add(2 * time.Minute)
	if wake(has, restart, &last, clock, func() {}) || restarts != 2 {
		t.Fatalf("%d", restarts)
	}
	now = now.Add(30 * time.Second)
	if wake(has, restart, &last, clock, func() {}) || restarts != 2 {
		t.Fatalf("again within the minute: %d", restarts)
	}
	now = now.Add(time.Minute)
	if !wake(has, restart, &last, clock, comes) || restarts != 3 {
		t.Fatalf("not again after the minute: %d", restarts)
	}
	// It may not be started again, as inside a snap: then nothing more is tried, and the call itself says what is wrong.
	there = false
	now = now.Add(2 * time.Minute)
	if wake(has, func() error { return errors.New("not allowed") }, &last, clock, comes) || there {
		t.Fatal("went on after a no")
	}
}
