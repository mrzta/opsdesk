// Package safe runs work so that a programming fault (a Go panic) is written to the log with its
// stack instead of ending the whole program. In the VPN service that matters most: the firewall
// rules live only as long as the service process, so a crash would open the network.
package safe

import (
	"errors"
	"runtime/debug"
	"strings"
	"time"
)

// Logf writes one line to a log. A nil Logf writes nothing.
type Logf func(format string, args ...any)

// ErrPanic is what a caller gets back when the work panicked. Its text is fit to show a person.
var ErrPanic = errors.New("Something went wrong in the app. Try again; if it keeps happening, restart the app.")

// Log lines are cut at 1000 characters, so the stack goes out in pieces below that.
const (
	chunk     = 900
	maxChunks = 6
)

// report writes the panic and a compact stack. Stacks hold function names and addresses, never
// the values of strings, so nothing secret ends up in the log.
func report(log Logf, name string, v any) {
	if log == nil {
		return
	}
	log("%s: panic: %.300v", name, v)
	stack := strings.Join(strings.Fields(string(debug.Stack())), " ")
	for i := 0; i < maxChunks && stack != ""; i++ {
		n := min(len(stack), chunk)
		log("%s: stack %d: %s", name, i+1, stack[:n])
		stack = stack[n:]
	}
}

// Recover is used as `defer safe.Recover(log, "name")` at the top of a goroutine or a callback
// from Windows: a panic is logged and the function returns normally.
func Recover(log Logf, name string) {
	if v := recover(); v != nil {
		report(log, name, v)
	}
}

// Catch is Recover that also runs then with ErrPanic after a panic, for example to clear a
// "busy" mark that the work would have cleared: `defer safe.Catch(log, "name", reset)`.
func Catch(log Logf, name string, then func(error)) {
	if v := recover(); v != nil {
		report(log, name, v)
		if then != nil {
			then(ErrPanic)
		}
	}
}

// Go runs f in a new goroutine; a panic there is logged and ends only that goroutine.
func Go(log Logf, name string, f func()) {
	go func() {
		defer Recover(log, name)
		f()
	}()
}

// Call runs f here and turns a panic into ErrPanic, so the caller can show it and reset its state.
func Call(log Logf, name string, f func() error) (err error) {
	defer func() {
		if v := recover(); v != nil {
			report(log, name, v)
			err = ErrPanic
		}
	}()
	return f()
}

// Do runs f here and reports whether it ended without a panic.
func Do(log Logf, name string, f func()) bool {
	return Call(log, name, func() error { f(); return nil }) == nil
}

// Pauses between restarts of a loop that panicked: they grow so a fault that repeats does not
// fill the log or keep a processor busy.
const (
	firstPause = time.Second
	lastPause  = time.Minute
	calm       = 5 * time.Minute // a run this long counts as healthy again
)

// Loop runs f, and runs it again after a pause each time it panics. It ends when f returns or
// stop is closed (a nil stop never closes). It is meant for `go safe.Loop(...)`.
func Loop(log Logf, name string, stop <-chan struct{}, f func()) {
	pause := firstPause
	for {
		start := time.Now()
		if Do(log, name, f) {
			return
		}
		if time.Since(start) >= calm {
			pause = firstPause
		}
		if log != nil {
			log("%s: starting again in %s", name, pause)
		}
		t := time.NewTimer(pause)
		select {
		case <-stop:
			t.Stop()
			return
		case <-t.C:
		}
		pause = min(pause*2, lastPause)
	}
}
