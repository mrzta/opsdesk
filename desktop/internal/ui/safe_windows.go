//go:build windows

package ui

// afterFault is for `defer safe.Catch(appLog, name, afterFault(state, reset))` in a goroutine started from
// the window thread: after a fault, reset runs on that thread, so nothing stays "busy" for ever.
func afterFault(state *appState, reset func(error)) func(error) {
	return func(err error) { post(state, func() { reset(err) }) }
}
