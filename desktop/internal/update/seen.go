package update

import "time"

// Wait is how long this PC knows a version before it installs by itself. Should somebody ever publish one in the owner's name, that is the
// time in which it can be taken back. Who presses the button does not wait.
const Wait = 24 * time.Hour

// Seen is the newest version that this PC heard of, and when it first did. Only its own clock counts: what the release page says about the
// time comes from who publishes.
type Seen struct {
	Version string `json:"version,omitempty"`
	At      int64  `json:"at,omitempty"`
}

// Note is what to keep after hearing of a version. Another version starts from the beginning, and so does a clock that was set back.
func (s Seen) Note(version string, now time.Time) Seen {
	if s.Version == version && s.At <= now.Unix() {
		return s
	}
	return Seen{Version: version, At: now.Unix()}
}

// Ripe is whether it was known for long enough.
func (s Seen) Ripe(version string, now time.Time) bool {
	return version != "" && s.Version == version && s.At > 0 && now.Unix()-s.At >= int64(Wait/time.Second)
}
