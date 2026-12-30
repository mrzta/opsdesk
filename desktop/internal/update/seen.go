package update

import "time"

// Wait is how long this PC knows a file before it installs it by itself. Should somebody ever publish one in the owner's name, that is the
// time in which it can be taken back. Who presses the button does not wait.
const Wait = 24 * time.Hour

// Seen is the newest version that the release page listed at the last look, with the SHA-256 of its file, and since when it did. The time is that of
// the page's own web server: nobody who publishes there can change it, and a wrong clock on this PC makes no update early.
type Seen struct {
	Version string `json:"version,omitempty"`
	Sum     string `json:"sum,omitempty"`
	At      int64  `json:"at,omitempty"`
}

// Note is what to keep after a look. Another version starts from the beginning, another file with the same version too, and one that was not listed
// in between as well.
func (s Seen) Note(now Source) Seen {
	switch {
	case now.Version == "" || now.Sum == "" || now.At.IsZero():
		return Seen{}
	case s.Version == now.Version && s.Sum == now.Sum && s.At > 0 && s.At <= now.At.Unix():
		return s
	}
	return Seen{Version: now.Version, Sum: now.Sum, At: now.At.Unix()}
}

// Ripe is whether what this look found was there for long enough.
func (s Seen) Ripe(now Source) bool {
	return s.At > 0 && s == s.Note(now) && now.At.Unix()-s.At >= int64(Wait/time.Second)
}

// Gone is whether a look did not find a downloaded file as it was. For one that somebody pressed the button for, a newer version does not count: they wanted this one.
func (s Staged) Gone(now Source, pressed bool) bool {
	return !s.Same(now) && !(pressed && Updater{Current: s.Version}.Newer(now.Version))
}

// Same is whether a downloaded file is the one that this look found.
func (s Staged) Same(now Source) bool { return s.Version == now.Version && s.Sum == now.Sum }
