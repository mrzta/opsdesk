//go:build linux

// OpsDesk VPN's window for Ubuntu, in GTK 4 and libadwaita. Like the one for Windows (desktop/window) it is a program of its own that
// the app starts and talks to through two pipes, one message on each line: a view or "show" comes in, an action goes out. It
// decides nothing: internal/window makes the view and checks what comes back. The window ends with the app.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"

	"codeberg.org/puregotk/puregotk/v4/adw"
	"codeberg.org/puregotk/puregotk/v4/gio"
	"codeberg.org/puregotk/puregotk/v4/glib"

	"wintray/internal/window"
)

const appID = "uk.devops.opsdesk"

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "the OpsDesk app starts this window: "+os.Args[0]+" <file for its size>")
		os.Exit(2)
	}
	runtime.LockOSThread()                                           // GTK stays on one thread
	app := adw.NewApplication(appID, gio.GApplicationNonUniqueValue) // the app already sees to there being one
	var s *shell
	activate := func(gio.Application) {
		if s != nil {
			return
		}
		s = open(app, os.Args[1])
		say("window 1") // Wayland gives no handle; this only says that it is there
		go listen(s)
	}
	app.ConnectActivate(&activate)
	os.Exit(int(app.Run(1, os.Args[:1])))
}

// listen reads until the app is gone.
func listen(s *shell) {
	lines := bufio.NewScanner(os.Stdin)
	lines.Buffer(nil, 4<<20)
	for lines.Scan() {
		if word, token, _ := strings.Cut(lines.Text(), " "); word == "show" {
			later(func() {
				if token != "" {
					s.win.SetStartupId(token) // Wayland only lets a window come to the front with one
				}
				s.win.Present()
			})
			continue
		}
		var v window.View
		if err := json.Unmarshal(lines.Bytes(), &v); err != nil {
			fmt.Fprintln(os.Stderr, "a view could not be read:", err)
			continue
		}
		later(func() { s.show(&v) })
	}
	later(func() { s.win.Close() })
}

var out sync.Mutex

func say(line string) bool {
	out.Lock()
	defer out.Unlock()
	_, err := fmt.Println(line)
	return err == nil
}

// send tells the app what was pressed, and says whether it got it. fields are name and value in turn.
func send(action string, fields ...any) bool {
	m := map[string]any{"action": action}
	for i := 0; i+1 < len(fields); i += 2 {
		m[fields[i].(string)] = fields[i+1]
	}
	line, err := json.Marshal(m)
	return err == nil && say(string(line))
}

// What other threads want done on GTK's. GTK gets one callback for all of it, because the binding never frees one.
var (
	waiting struct {
		sync.Mutex
		todo []func()
	}
	drain glib.SourceFunc = func(uintptr) bool {
		waiting.Lock()
		todo := waiting.todo
		waiting.todo = nil
		waiting.Unlock()
		for _, f := range todo {
			guarded(f)
		}
		return false
	}
)

func later(f func()) {
	waiting.Lock()
	defer waiting.Unlock()
	waiting.todo = append(waiting.todo, f)
	if len(waiting.todo) == 1 {
		glib.IdleAdd(&drain, 0)
	}
}

// guarded keeps the window when one view can not be drawn: the next may be better. The app logs what is said here.
func guarded(f func()) {
	defer func() {
		if e := recover(); e != nil {
			fmt.Fprintln(os.Stderr, "the window failed:", e)
		}
	}()
	f()
}
