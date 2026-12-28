package win

import (
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/windows/svc"

	"wintray/internal/vpn/wire"
)

// While an update replaces the service there is no second without rules: those of the helper stand before the installer
// starts, and end as soon as the service that runs afterwards has its own.
func TestAnUpdateLeavesNoGap(t *testing.T) {
	const never = time.Hour
	for name, c := range map[string]struct {
		back, over time.Duration // the service with its own rules is there again; the installer is done
		old        bool          // it is the old version
		off        bool          // the person does not want to be connected
		lifted     time.Duration // at the latest
		no         error         // of Windows, to the helper's rules
	}{
		"it works":                      {back: 12 * time.Second, over: 20 * time.Second, lifted: 14 * time.Second},
		"it fails, the old one is back": {back: 33 * time.Second, over: 30 * time.Second, old: true, lifted: 35 * time.Second},
		"it hangs":                      {back: installLimit + 2*time.Second, over: installLimit, old: true, lifted: installLimit + 4*time.Second},
		"the service never comes back":  {back: never, over: 20 * time.Second, lifted: 81 * time.Second},
		"disconnected":                  {back: 12 * time.Second, over: 20 * time.Second, off: true, lifted: 2 * time.Second},
		"Windows takes no rules":        {no: errors.New("refused")},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start, held, lifted, worked := time.Now(), false, time.Duration(0), false
				// The old service stops after five seconds.
				service := func() *wire.Status {
					s := &wire.Status{Version: "1.0.0", Want: !c.off, Protection: &wire.Protection{}}
					if at := time.Since(start); at >= c.back && !c.old {
						s.Version = "2.0.0"
					} else if at >= 5*time.Second && at < c.back {
						return nil
					}
					return s
				}
				err := covered(func() (func(), error) {
					held = c.no == nil
					return func() { held, lifted = false, time.Since(start) }, c.no
				}, func(over bool) bool { return guarded(service(), "2.0.0", over) }, func() {
					for worked = true; time.Since(start) < c.over; time.Sleep(time.Second) {
						if !held && !c.off && service() == nil {
							t.Errorf("open after %v", time.Since(start))
						}
					}
				})
				if !errors.Is(err, c.no) || worked == (c.no != nil) {
					t.Fatalf("%v, replaced: %v", err, worked)
				}
				if c.no == nil && (held || lifted > c.lifted || c.back != never && !c.off && lifted < c.back) {
					t.Fatalf("lifted after %v, still held: %v", lifted, held)
				}
			})
		})
	}
	// Only a service whose rules are in place takes over.
	if s := (&wire.Status{Version: "2.0.0", Want: true, Protection: &wire.Protection{Problem: "refused"}}); guarded(s, "2.0.0", true) || guarded(nil, "2.0.0", true) {
		t.Error("lifted although the service has no rules")
	}
	if installLimit > 5*time.Minute {
		t.Error("an installer that hangs keeps the PC offline for longer than five minutes")
	}
}

// At a shutdown other programs run on for a while, so the service does not end the tunnel and the rules by itself.
func TestTheRulesOutliveAShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		requests, status, stopped := make(chan svc.ChangeRequest), make(chan svc.Status, 9), make(chan struct{})
		go func() {
			defer close(stopped)
			untilStopped(requests, status)
		}()
		if s := <-status; s.State != svc.Running || s.Accepts != svc.AcceptStop {
			t.Fatalf("%+v: Windows would ask it to stop at a shutdown", s)
		}
		requests <- svc.ChangeRequest{Cmd: svc.Shutdown}
		synctest.Wait()
		select {
		case <-stopped:
			t.Fatal("the rules go while Windows still runs")
		default:
		}
		requests <- svc.ChangeRequest{Cmd: svc.Stop}
		<-stopped
	})
}
