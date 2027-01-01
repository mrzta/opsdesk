//go:build linux

package main

import (
	_ "embed"
	"fmt"
	"os"
	"strings"
	"unsafe"

	"codeberg.org/puregotk/puregotk/v4/adw"
	"codeberg.org/puregotk/puregotk/v4/gdk"
	"codeberg.org/puregotk/puregotk/v4/gio"
	"codeberg.org/puregotk/puregotk/v4/glib"
	"codeberg.org/puregotk/puregotk/v4/gtk"

	"wintray/internal/window"
)

//go:embed window.ui
var layout string

//go:embed style.css
var style string

const front = "vpn"

// shell is the window with all its pages.
type shell struct {
	win     *adw.ApplicationWindow
	nav     *adw.NavigationView
	build   *gtk.Builder
	parts   map[string]uintptr
	actions map[string]*gio.SimpleAction

	view         *window.View
	busy, before string // the pressed button that still works, and what the app said until then
	fault        string
	told         string // the fault that was shown last
	patience     uint32
	drawn        string    // the login page that has had the focus
	given        [2]string // the server and the name that the app said last
	asked        string    // the question on the page
	noticed      []window.NoticeView
	listed       []window.ExitView
	named        []window.NameView
	steps        []window.AskStep
	turns        []window.AskSwitch
	boxed        *window.BoxView
	dialog       *adw.AlertDialog

	// The binding makes one callback for each of these for good, so there are few, and they live as long as the window.
	pressed, turned func(gio.SimpleAction, uintptr)
	entered         func(adw.EntryRow)
	answered        func(adw.AlertDialog, string)
	closing         func(gtk.Window) bool
	giveUp          glib.SourceFunc
}

// part is a widget of window.ui. A name that is not there is a mistake in this program (window_test.go looks for them).
func (s *shell) part(id string) uintptr {
	if p, ok := s.parts[id]; ok {
		return p
	}
	o := s.build.GetObject(id)
	if o == nil {
		panic("window.ui has no " + id)
	}
	s.parts[id] = o.GoPointer()
	return s.parts[id]
}

func (s *shell) widget(id string) *gtk.Widget   { return gtk.WidgetNewFromInternalPtr(s.part(id)) }
func (s *shell) button(id string) *gtk.Button   { return gtk.ButtonNewFromInternalPtr(s.part(id)) }
func (s *shell) row(id string) *adw.ActionRow   { return adw.ActionRowNewFromInternalPtr(s.part(id)) }
func (s *shell) entry(id string) *adw.EntryRow  { return adw.EntryRowNewFromInternalPtr(s.part(id)) }
func (s *shell) list(id string) *gtk.ListBox    { return gtk.ListBoxNewFromInternalPtr(s.part(id)) }
func (s *shell) stack(id string) *gtk.Stack     { return gtk.StackNewFromInternalPtr(s.part(id)) }
func (s *shell) see(id string, yes bool)        { s.widget(id).SetVisible(yes) }
func (s *shell) enable(action string, can bool) { s.actions[action].SetEnabled(can) }
func (s *shell) text(id, text string)           { gtk.LabelNewFromInternalPtr(s.part(id)).SetText(text) }
func (s *shell) textOrNone(id, text string)     { s.text(id, text); s.see(id, text != "") }
func (s *shell) put(id, text, action string)    { s.label(id, text, action); s.see(id, text != "") }
func (s *shell) label(id, text, argument string) {
	s.button(id).SetLabel(text)
	s.button(id).SetActionTargetValue(glib.NewVariantString(argument))
}

func open(app *adw.Application, kept string) *shell {
	css := gtk.NewCssProvider()
	css.LoadFromString(style)
	gtk.StyleContextAddProviderForDisplay(gdk.DisplayGetDefault(), css, uint32(gtk.STYLE_PROVIDER_PRIORITY_APPLICATION))

	s := &shell{build: gtk.NewBuilderFromString(layout, len(layout)), parts: map[string]uintptr{}, actions: map[string]*gio.SimpleAction{}}
	s.win = adw.ApplicationWindowNewFromInternalPtr(s.part("window"))
	s.nav = adw.NavigationViewNewFromInternalPtr(s.part("nav"))
	s.win.SetApplication(&app.Application)
	s.connect(kept)
	w, h := 480, 760
	if b, err := os.ReadFile(kept); err == nil {
		var kw, kh int
		if n, _ := fmt.Sscanf(string(b), "%d %d", &kw, &kh); n == 2 && kw >= 360 && kh >= 480 && kw < 10000 && kh < 10000 {
			w, h = kw, kh
		}
	}
	s.win.SetDefaultSize(int32(w), int32(h))
	s.wait() // also when the first view never comes
	s.draw()
	s.win.Present()
	return s
}

// connect makes the actions that window.ui names. Those with a state are switches: they move when the app says so, not when pressed.
func (s *shell) connect(kept string) {
	s.pressed = func(a gio.SimpleAction, p uintptr) { guarded(func() { s.press(a.GetName(), argument(p)) }) }
	s.turned = func(a gio.SimpleAction, p uintptr) { guarded(func() { s.turn(a.GetName(), variant(p)) }) }
	add := func(name string, a *gio.SimpleAction) {
		s.actions[name] = a
		a.ConnectActivate(&s.pressed)
		s.win.AddAction(a)
	}
	for _, name := range []string{"send", "answer", "go", "copy"} {
		add(name, gio.NewSimpleAction(name, glib.NewVariantType("s")))
	}
	for _, name := range []string{"power", "login", "escape"} {
		add(name, gio.NewSimpleAction(name, nil))
	}
	for _, name := range []string{"set_dns", "set_kill", "set_share", "set_direct", "set_startup", "set_auto_update"} {
		s.state(name, nil, glib.NewVariantBoolean(false))
	}
	s.state("choose_exit", glib.NewVariantType("s"), glib.NewVariantString(noExit))

	s.entered = func(e adw.EntryRow) {
		guarded(func() {
			if s.view != nil && s.view.Ask != nil {
				if !s.view.Ask.MainOff {
					s.press("answer", "main")
				}
				return
			}
			s.press("login", "")
		})
	}
	for _, id := range []string{"server_box", "name_box", "password_box", "ask_address", "ask_code"} {
		s.entry(id).ConnectEntryActivated(&s.entered)
	}
	s.answered = func(d adw.AlertDialog, response string) {
		if s.dialog == nil || s.dialog.GoPointer() != d.GoPointer() {
			return // the app took it away itself
		}
		s.dialog = nil
		send("box", "question", s.boxed.ID, "on", response == "yes")
	}
	s.closing = func(gtk.Window) bool {
		var w, h int32
		s.win.GetDefaultSize(&w, &h)
		_ = os.WriteFile(kept, fmt.Appendf(nil, "%d %d", w, h), 0o600)
		return false
	}
	s.win.ConnectCloseRequest(&s.closing)
	s.giveUp = func(uintptr) bool {
		s.patience = 0
		guarded(func() {
			s.fault = "Nothing has changed yet. Try again."
			if s.view == nil {
				s.fault = "The app did not answer this window. Close it and open it again."
			}
			s.busy = ""
			s.draw()
		})
		return false
	}
}

// noExit is the state before the app said which exit node it is; no node has this name.
const noExit = "\x01"

func (s *shell) state(name string, kind *glib.VariantType, now *glib.Variant) {
	a := gio.NewSimpleActionStateful(name, kind, now)
	a.ConnectChangeState(&s.turned)
	s.actions[name] = a
	s.win.AddAction(a)
}

func variant(p uintptr) *glib.Variant { return *(**glib.Variant)(unsafe.Pointer(&p)) }

func argument(p uintptr) string {
	if p == 0 {
		return ""
	}
	return variant(p).GetString(nil)
}

func (s *shell) wait() {
	s.done()
	s.patience = glib.TimeoutAdd(15000, &s.giveUp, 0)
}

func (s *shell) done() {
	s.busy = ""
	if s.patience != 0 {
		glib.SourceRemove(s.patience)
		s.patience = 0
	}
}

var working = map[string]string{"connect": "Connecting…", "disconnect": "Disconnecting…", "check_leaks": "Checking…"}

// send passes an action on. A button that takes a while says so until the app has something new.
func (s *shell) send(action string, fields ...any) {
	if s.busy == action || action == "check_leaks" && s.view != nil && s.view.Leaks.Checking {
		return
	}
	s.fault = ""
	if !send(action, fields...) {
		s.fault = "This window can not reach the app. Close it and open it again."
	} else if working[action] != "" {
		s.wait()
		s.busy, s.before = action, mark(s.view)
	}
	s.draw()
}

func (s *shell) press(name, argument string) {
	v := s.view
	switch name {
	case "go":
		if s.nav.GetVisiblePageTag() != argument {
			s.nav.PushByTag(argument)
		}
	case "copy":
		s.widget("window").GetClipboard().SetText(argument)
	case "send":
		if argument != "" {
			s.send(argument)
		}
	case "power":
		if v != nil && v.VPN.PrimaryAction != "" && s.busy == "" {
			s.send(v.VPN.PrimaryAction)
		}
	case "escape":
		s.press("answer", "second")
	case "answer":
		if argument != "" {
			s.send("answer", "button", argument, "question", s.asked, "address", s.entry("ask_address").GetText(), "code", s.entry("ask_code").GetText())
		}
	case "login":
		switch {
		case v == nil || v.Login == nil || v.Login.Busy:
		case v.Login.Who:
			s.send("login", "person", s.entry("name_box").GetText(), "password", s.entry("password_box").GetText())
		default:
			server := s.entry("server_box").GetText()
			s.send("login_server", "server", server)
			if strings.Contains(strings.ToLower(server), "/setup?token=") {
				s.entry("server_box").SetText("") // it opens in the browser
			}
		}
	}
}

// turn asks the app for a switch or another exit node.
func (s *shell) turn(name string, to *glib.Variant) {
	if button, ok := strings.CutPrefix(name, askSwitch); ok {
		s.press("answer", button)
	} else if name == "choose_exit" {
		if exit := to.GetString(nil); s.view != nil && !current(s.view.Exits.Options, exit) {
			s.send(name, "exit", exit)
		}
	} else {
		s.send(name, "on", to.GetBoolean())
	}
}

func current(all []window.ExitView, name string) bool {
	for _, e := range all {
		if e.Current {
			return e.Name == name
		}
	}
	return false
}
