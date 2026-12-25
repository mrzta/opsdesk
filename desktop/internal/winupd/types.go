// Package winupd reads and installs Windows updates through Windows' own update agent
// (Microsoft.Update.Session). The record it produces is the small JSON shape the server stores.
// This file holds the cross-platform rules and limits; COM is only in the windows files.
package winupd

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	TextMax      = 200
	MaxWaiting   = 100
	MaxRecent    = 50
	MaxUpdateIDs = 100
)

// Waiting is one update Windows offers to install.
type Waiting struct {
	ID         string `json:"id"`
	Title      string `json:"title"`
	KB         string `json:"kb"`
	Kind       string `json:"kind"`
	Size       int64  `json:"size"`
	Restart    bool   `json:"restart"`
	Downloaded bool   `json:"downloaded"`
	Since      int64  `json:"since"`
}

// Recent is one past Windows update event from the update agent's history.
type Recent struct {
	Title string `json:"title"`
	KB    string `json:"kb"`
	At    int64  `json:"at"`
	OK    bool   `json:"ok"`
	Code  string `json:"code"`
}

// Progress is one install run's state. It travels both in the service's status answer and in
// the PC's updates record. Done is the number just started/finished out of Total.
type Progress struct {
	State    string   `json:"state"`
	Done     int      `json:"done"`
	Total    int      `json:"total"`
	Error    string   `json:"error"`
	Warning  string   `json:"warning,omitempty"`
	Reboot   bool     `json:"reboot"`
	Started  int64    `json:"started"`
	Finished int64    `json:"finished"`
	IDs      []string `json:"ids,omitempty"`
}

// Record is what the tray app sends to the server.
type Record struct {
	Checked     int64     `json:"checked"`
	OK          bool      `json:"ok"`
	Error       string    `json:"error"`
	Edition     string    `json:"edition"`
	Build       string    `json:"build"`
	Restart     bool      `json:"restart"`
	ActiveHours []int     `json:"active_hours"`
	Waiting     []Waiting `json:"waiting"`
	Recent      []Recent  `json:"recent"`
	App         string    `json:"app"`
	CanInstall  bool      `json:"can_install"`
	Install     *Progress `json:"install"`
}

// Item is one waiting update with its backend's private handle.
type Item struct {
	ID         string
	Title      string
	KB         string
	Kind       string
	Size       int64
	Restart    bool
	Downloaded bool
	Ref        any
}

// InstallResult is Windows' answer after installing.
type InstallResult struct {
	Reboot bool
}

// CodeError carries a Windows error code (an HRESULT) from the update agent.
type CodeError struct {
	Code   int32
	Detail string
}

func (e *CodeError) Error() string {
	if e.Detail != "" {
		return fmt.Sprintf("Windows Update error 0x%08X: %s", uint32(e.Code), CleanText(e.Detail))
	}
	return fmt.Sprintf("Windows Update error 0x%08X", uint32(e.Code))
}

// Skipped says why a scheduled check did not run (battery or a metered connection).
type Skipped struct {
	Reason string
}

func (e *Skipped) Error() string { return "Windows Update check skipped: " + e.Reason }

// IsSkipped reports whether err is a deliberate skipped check.
func IsSkipped(err error) bool {
	var s *Skipped
	return errors.As(err, &s)
}

// PlainError is Windows' own message for a failure, with the code.
func PlainError(err error) string {
	if err == nil {
		return ""
	}
	var ce *CodeError
	if errors.As(err, &ce) {
		text := plainCode(ce.Code)
		if ce.Detail != "" {
			text += " " + CleanText(ce.Detail)
		}
		return CleanText(text)
	}
	return CleanText(err.Error())
}

// CleanText removes control characters, trims and cuts to TextMax characters.
func CleanText(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 32 && r != 127 {
			b.WriteRune(r)
		}
	}
	out := []rune(strings.TrimSpace(b.String()))
	if len(out) > TextMax {
		out = out[:TextMax]
	}
	return string(out)
}

// Normalize enforces the record's limits: 100 waiting, 50 recent, all text cleaned to 200 chars.
func Normalize(r Record) Record {
	r.Error = CleanText(r.Error)
	r.Edition = CleanText(r.Edition)
	r.Build = CleanText(r.Build)
	r.App = CleanText(r.App)
	r.ActiveHours = validHours(r.ActiveHours)
	if len(r.Waiting) > MaxWaiting {
		r.Waiting = r.Waiting[:MaxWaiting]
	}
	out := make([]Waiting, 0, len(r.Waiting))
	for _, w := range r.Waiting {
		out = append(out, Waiting{
			ID: CleanText(w.ID), Title: CleanText(w.Title), KB: CleanText(w.KB),
			Kind: validKind(w.Kind), Size: max(0, w.Size), Restart: w.Restart,
			Downloaded: w.Downloaded, Since: max(0, w.Since),
		})
	}
	r.Waiting = out
	if len(r.Recent) > MaxRecent {
		r.Recent = r.Recent[:MaxRecent]
	}
	hist := make([]Recent, 0, len(r.Recent))
	for _, h := range r.Recent {
		hist = append(hist, Recent{
			Title: CleanText(h.Title), KB: CleanText(h.KB), At: max(0, h.At),
			OK: h.OK, Code: CleanText(h.Code),
		})
	}
	r.Recent = hist
	if r.Install != nil {
		p := *r.Install
		p.State = validState(p.State)
		p.Error = CleanText(p.Error)
		p.Warning = CleanText(p.Warning)
		if len(p.IDs) > MaxUpdateIDs {
			p.IDs = p.IDs[:MaxUpdateIDs]
		}
		ids := make([]string, 0, len(p.IDs))
		for _, id := range p.IDs {
			if id = CleanText(id); id != "" {
				ids = append(ids, id)
			}
		}
		p.IDs = ids
		p.Done, p.Total = max(0, p.Done), max(0, p.Total)
		r.Install = &p
	}
	return r
}

func validHours(h []int) []int {
	if len(h) != 2 || h[0] < 0 || h[0] > 23 || h[1] < 0 || h[1] > 24 {
		return nil
	}
	return []int{h[0], h[1]}
}

func validKind(k string) string {
	k = strings.ToLower(strings.TrimSpace(k))
	switch k {
	case "security", "quality", "feature", "driver", "defender", "other":
		return k
	}
	return "other"
}

func validState(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "idle", "searching", "downloading", "installing", "done", "failed":
		return s
	}
	return "idle"
}

// Classify maps an update's type, categories and title to the record's small set of kinds.
func Classify(driver bool, categories []string, title, severity string) string {
	low := strings.ToLower(strings.Join(categories, " ") + " " + title)
	if driver || strings.Contains(low, "driver") {
		return "driver"
	}
	if strings.Contains(low, "defender") || strings.Contains(low, "security intelligence") ||
		strings.Contains(low, "definition update") || strings.Contains(low, "antivirus") {
		return "defender"
	}
	if strings.Contains(low, "feature pack") || strings.Contains(low, "upgrade") || strings.Contains(low, "feature update") ||
		strings.Contains(low, "next version") {
		return "feature"
	}
	if strings.TrimSpace(severity) != "" || strings.Contains(low, "security update") ||
		strings.Contains(low, "security") && strings.Contains(low, "critical") {
		return "security"
	}
	if strings.Contains(low, "cumulative") || strings.Contains(low, "quality update") ||
		strings.Contains(low, "monthly rollup") || strings.Contains(low, "updates") {
		return "quality"
	}
	return "other"
}

// CleanIDs checks the ids list of the service's one update message.
func CleanIDs(ids []string) ([]string, error) {
	if len(ids) == 0 {
		return nil, errors.New("No update ids were given.")
	}
	if len(ids) > MaxUpdateIDs {
		return nil, fmt.Errorf("At most %d update ids are accepted.", MaxUpdateIDs)
	}
	out := make([]string, 0, len(ids))
	seen := map[string]bool{}
	for _, raw := range ids {
		id := strings.TrimSpace(raw)
		if id == "" || len(id) > TextMax || strings.ContainsAny(id, "\r\n\x00") {
			return nil, errors.New("An update id is not valid.")
		}
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out, nil
}

// Select keeps only waiting updates whose ids were named, and never a driver or feature update
// that the message did not name.
func Select(waiting []Item, ids []string) []Item {
	named := make(map[string]bool, len(ids))
	for _, id := range ids {
		named[id] = true
	}
	var out []Item
	for _, u := range waiting {
		if !named[u.ID] {
			continue
		}
		out = append(out, u)
	}
	return out
}

// UnixFromDate converts an OLE Automation DATE (days since 1899-12-30) to Unix seconds.
func UnixFromDate(date float64) int64 {
	if date <= 0 {
		return 0
	}
	return int64((date - 25569.0) * 86400.0)
}

// Now and time are kept here so tests can use the same conversions.
func nowUnix() int64 { return time.Now().Unix() }
