// Package core is the small, read-only client behind the tray app.
//
// It reads one filtered status document over HTTPS with a read-only Bearer token and can
// follow the server's status-only live stream. The only other things it can send are the exit
// node choice (app.set_exit) and, for a "manage" token, /api/agent/*.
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
	Alerts     []Alert  `json:"alerts"`
	Devices    []Device `json:"devices"`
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

// Alert is one open needs-attention item. URL is a page path on the same server.
type Alert struct {
	ID       string `json:"id"`
	Severity string `json:"severity"` // critical, warning or info
	Tone     string `json:"tone"`
	Title    string `json:"title"`
	Subject  string `json:"subject"`
	Since    int64  `json:"since"` // unix seconds
	URL      string `json:"url"`   // "/app/..."
}

// Device is one VPN client: no address, keys or metrics.
type Device struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Online  bool   `json:"online"`
	State   string `json:"state"`
	Tone    string `json:"tone"`
	Label   string `json:"label"`
	Managed bool   `json:"managed"`
}

// Exits is which exit-node mapping is active and whether each node is reachable.
type Exits struct {
	Nodes   []ExitNode        `json:"nodes"`
	Devices map[string]string `json:"devices"` // device name -> exit node name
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
	for _, a := range s.Alerts {
		if strings.EqualFold(a.Severity, "critical") {
			return Critical
		}
	}
	if len(s.Missing) > 0 {
		return Warning
	}
	if strings.EqualFold(s.Health.State, "warn") {
		return Warning
	}
	if len(s.Alerts) > 0 {
		return Warning
	}
	// An empty or "unknown" health state is not fine either.
	if !strings.EqualFold(s.Health.State, "ok") {
		return Warning
	}
	return Healthy
}

// News decides which alerts deserve a Windows notification. The zero value is ready to use.
type News struct {
	started bool
	open    map[string]bool
}

// Fresh returns alerts that are newly open since the last call. Alerts already open when
// the first Live status arrives are not news; each alert is returned once and not again
// while it stays open. If it closes and opens again later, it is news again.
func (n *News) Fresh(u Update) []Alert {
	if u.Link != Live || u.Status == nil {
		return nil
	}
	nowOpen := make(map[string]bool, len(u.Status.Alerts))
	for _, a := range u.Status.Alerts {
		nowOpen[a.ID] = true
	}
	if !n.started {
		n.started = true
		n.open = nowOpen
		return nil
	}
	var fresh []Alert
	for _, a := range u.Status.Alerts {
		if !n.open[a.ID] {
			fresh = append(fresh, a)
		}
	}
	n.open = nowOpen
	return fresh
}
