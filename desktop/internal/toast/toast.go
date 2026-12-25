// Package toast shows Windows notifications that stay in the action centre, without an
// installer, a shortcut, a COM server or a helper program.
//
// Clicks come back as a start of the program with "<scheme>:open?to=..." (see ParseLaunch).
// Any web page can call such an address, so it can only open a place, never do something.
package toast

// App is who the notifications are from. It is registered under HKCU only.
type App struct {
	ID       string // AppUserModelId, for example "OpsDesk.Desktop"
	Name     string // shown on each notification
	IconPath string // a picture file, may be empty
	Scheme   string // the address scheme a click uses, for example "opsdesk"
	Exe      string // full path of the program that the scheme starts
}

// Note is one notification.
type Note struct {
	ID          string // the alert's id: a second note with the same ID replaces the first
	Group       string // "alerts", "updates", ...
	Title, Body string
	Open        string   // place in the app to open on a click, "#/m/<id>" for example
	Buttons     []Button // at most 3 are used
	Urgent      bool     // stays on screen until dismissed
	Silent      bool
}

// Button opens a place in the app.
type Button struct {
	Text, Open string
}
