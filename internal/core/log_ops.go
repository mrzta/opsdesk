package core

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"regexp"
	"slices"
	"strings"

	"github.com/mrzta/opsdesk/internal/invites"
	"github.com/mrzta/opsdesk/internal/logs"
)

// The central log: lines of the Windows and Android apps, errors in the pages, and this server's own.

const (
	sendMost  = 200 // lines in one call
	sendBytes = 256 * 1024
)

var (
	refRe    = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,64}$`)
	logParts = strings.Fields("vpn exit update agent page sign-in helper jobs app crash")
)

// RegisterLogs registers them.
func RegisterLogs(r *Registry) {
	define(r, "logs.send", ModeWrite, "Accept log lines from the Windows or Android app, with repeats safe to send again",
		"invalid_input busy forbidden", "accepted:int, repeated:int", logsSend)
	define(r, "logs.list", ModeRead, "Read the central log newest first with filters for app, device, level and text",
		"invalid_input forbidden", "lines:list[dict[str, Any]], more:bool, apps:list[str], devices:list[str], kept_days:int, total:int", logsList)
	reports := invites.NewRequestLimiter(20, 600) // of one browser
	define(r, "client.report_error", ModeWrite, "Write an error the interface ran into to the server's log (rate-limited, always ok).",
		"invalid_input", "ok:bool",
		func(_ context.Context, op OpContext, in reportInput) (any, error) {
			who := "ip:" + op.CallerIP
			if op.SessionID != "" {
				who = "sid:" + op.SessionID
			}
			if reports.Allow(who) {
				op.report(in)
			}
			return map[string]any{"ok": true}, nil // a report that is dropped must never become a second error
		})
}

type logsSendInput struct {
	App     string           `json:"app"`
	Lines   []map[string]any `json:"lines" type:"tuple[dict[str, Any], ...]"`
	Version string           `json:"version" def:""`
	Device  string           `json:"device" def:""`
}

func short(text string, most int) string { return logs.Cut(strings.TrimSpace(logs.Clean(text)), most) }

func logsSend(_ context.Context, op OpContext, in logsSendInput) (any, error) {
	invalid := func(message string) (any, error) { return nil, fail("invalid_input", message, 400) }
	app := strings.ToLower(strings.TrimSpace(in.App))
	if app != "windows" && app != "android" {
		return invalid("app must be windows or android")
	}
	device := in.Device
	if tok := op.AppToken; tok != nil { // an app speaks for its own device only
		if tok.Scope != "exit" && tok.Scope != "manage" {
			return nil, fail("forbidden", "This app token cannot send logs.", 403)
		}
		device = tok.Device
	}
	device = short(device, 64)
	if len(in.Lines) > sendMost {
		return invalid("At most 200 lines in one call.")
	}
	var size bytes.Buffer
	enc := json.NewEncoder(&size)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(in.Lines); err != nil || size.Len() > sendBytes {
		return invalid("At most 256 KB of lines in one call.")
	}
	entries := make([]logs.Entry, 0, len(in.Lines))
	for _, x := range in.Lines {
		e := logs.Entry{
			App: app, Device: device, Version: short(in.Version, 40), Level: strings.ToLower(strings.TrimSpace(str(x["level"]))),
			Part: strings.ToLower(strings.TrimSpace(str(x["part"]))), Ref: str(x["ref"]),
		}
		if !refRe.MatchString(e.Ref) {
			return invalid("ref must be 1 to 64 characters of A-Z a-z 0-9 . _ : -")
		}
		var ok bool
		if e.At, ok = x["at"].(float64); !ok {
			return invalid("at must be a number of unix seconds")
		}
		if e.Level != "info" && e.Level != "warn" && e.Level != "error" {
			return invalid("level must be info, warn or error")
		}
		if !slices.Contains(logParts, e.Part) {
			return invalid("part is not a known short word")
		}
		if e.Text, ok = x["text"].(string); !ok {
			return invalid("text must be text")
		}
		entries = append(entries, e)
	}
	if !op.Logs.Allowed(app+"\x00"+device, len(entries), op.nowSecs()) {
		return nil, fail("busy", "Too many log lines; wait a few minutes.", 429)
	}
	accepted, repeated, err := op.Logs.Add(entries, op.nowSecs(), nil)
	if err != nil {
		return nil, fail("busy", "The log can't be written right now; send again later.", 503)
	}
	return map[string]any{"accepted": accepted, "repeated": repeated}, nil
}

type logsListInput struct {
	App    string `json:"app" def:""`
	Device string `json:"device" def:""`
	Level  string `json:"level" def:""`
	Text   string `json:"q" def:""`
	Before int64  `json:"before" def:"0"`
	After  int64  `json:"after" def:"0"`
	Limit  int    `json:"limit" def:"100"`
}

func logsList(_ context.Context, op OpContext, in logsListInput) (any, error) {
	if op.AppToken != nil {
		return nil, fail("forbidden", "logs.list is not available to app tokens.", 403)
	}
	level := strings.ToLower(strings.TrimSpace(in.Level))
	if !slices.Contains([]string{"", "warn", "error", "info"}, level) {
		return nil, fail("invalid_input", "level must be empty, warn or error", 400)
	}
	got, err := op.Logs.List(logs.Filter{
		App: strings.TrimSpace(in.App), Device: strings.TrimSpace(in.Device), Level: level, Text: in.Text,
		Before: in.Before, After: in.After, Limit: in.Limit,
	})
	if err != nil { // the page shows an empty log rather than an error
		log.Printf("INFO reading the log: %v", err)
	}
	return map[string]any{
		"lines": got.Lines, "more": got.More, "apps": got.Apps, "devices": got.Devices, "kept_days": logs.KeepDays, "total": got.Total,
	}, nil
}

type reportInput struct {
	Where   string `json:"where"`
	Message string `json:"message"`
	Stack   string `json:"stack" def:""`
	Version string `json:"version" def:""`
	App     string `json:"app" def:"web"`
}

func (o OpContext) report(in reportInput) {
	app := map[string]string{"windows": "windows", "app": "windows", "android": "android"}[strings.ToLower(logs.OneLine(in.App, 20))]
	if app == "" {
		app = "web"
	}
	e := logs.Entry{At: o.nowSecs(), App: app, Version: logs.OneLine(in.Version, 40), Level: "error", Part: "page"}
	if o.AppToken != nil {
		e.Device = o.AppToken.Device
	}
	where, message := logs.OneLine(in.Where, 200), logs.OneLine(in.Message, 300)
	if where == "" {
		where = "-"
	}
	if message == "" {
		message = "-"
	}
	e.Text = where + ": " + message
	if in.Stack != "" {
		e.Text += "\n" + logs.Cut(in.Stack, 2000)
	}
	_, _, _ = o.Logs.Add([]logs.Entry{e}, e.At, nil)
}
