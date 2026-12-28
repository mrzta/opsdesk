// Package core is the small, read-only client behind the tray app.
//
// It reads one filtered status document over HTTPS with a read-only Bearer token and can
// follow the server's status-only live stream. The only other things it can send are the exit
// node choice (app.set_exit), its own log lines (logs.send) and the questions about this PC's VPN
// settings under /api/agent/vpn/.
package core

import (
	"strings"
	"time"
)

// Status is what GET /api/v1/ops/app.status returns under "result", and what the stream's
// "status" event carries.
type Status struct {
	Version    string   `json:"version"`
	ServerName string   `json:"server_name"`
	Health     Health   `json:"health"`
	Exits      Exits    `json:"exits"`
	Missing    []string `json:"missing"`
	Me         Me       `json:"me"`
	Tray       *Release `json:"tray"`
	TrayError  string   `json:"tray_error"` // why the newest version could not be read
}

// Release is the newest tray release the server has seen.
type Release struct {
	Version string `json:"version"`
	URL     string `json:"url"`
}

// Health is the server's own overall health line.
type Health struct {
	State  string `json:"state"` // ok, warn, down or unknown
	Label  string `json:"label"`
	Detail string `json:"detail"`
}

// Exits is whether each exit node is reachable.
type Exits struct {
	Nodes []ExitNode `json:"nodes"`
}

// ExitNode is one configured exit node.
type ExitNode struct {
	Name string `json:"name"`
	Exit bool   `json:"exit"`
	Lost int    `json:"lost"`
}

// Link is the connection to the server.
type Link int

const (
	Connecting Link = iota
	Live
	Offline
	Refused // the token is unknown, revoked or expired: stop for good
	BadCert
)

// Update is the latest state. Status is the last known one and At is when it was true.
type Update struct {
	Link       Link
	Status     *Status
	At         time.Time
	Why        string
	CertSHA256 string // BadCert: the new leaf certificate fingerprint, when known
}

// Level is the traffic-light level shown to the user.
type Level int

const (
	Unknown Level = iota
	Healthy
	Warning
	Critical
)

// LevelOf turns an update into a level. Anything not Live is unknown, and Missing means
// the server could not read that part, so it must never look healthy.
func LevelOf(u Update) Level {
	if u.Link != Live || u.Status == nil {
		return Unknown
	}
	s := u.Status
	if strings.EqualFold(s.Health.State, "down") {
		return Critical
	}
	if len(s.Missing) > 0 {
		return Warning
	}
	if strings.EqualFold(s.Health.State, "warn") {
		return Warning
	}
	// An empty or "unknown" health state is not fine either.
	if !strings.EqualFold(s.Health.State, "ok") {
		return Warning
	}
	return Healthy
}
