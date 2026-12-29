package core

import (
	"cmp"
	"context"
	"log"
	"strings"
	"time"

	"github.com/mrzta/opsdesk/internal/auth"
	"github.com/mrzta/opsdesk/internal/logs"
)

// RegisterReports registers how the page says that something in it broke.
func RegisterReports(r *Registry) {
	reports := auth.NewRequestLimiter(20, 10*time.Minute) // of one browser
	define(r, "client.report_error", ModeWrite, "Write an error the interface ran into to the server's log (rate-limited, always ok).",
		"invalid_input", "ok:bool",
		func(_ context.Context, op OpContext, in reportInput) (any, error) {
			who := "ip:" + op.CallerIP
			if op.SessionID != "" {
				who = "sid:" + op.SessionID
			}
			if reports.Allow(who) {
				log.Print("ERROR " + in.String())
			}
			return map[string]any{"ok": true}, nil // a report that is dropped must never become a second error
		})
}

type reportInput struct {
	Where   string `json:"where"`
	Message string `json:"message"`
	Stack   string `json:"stack" def:""`
	Version string `json:"version" def:""`
	App     string `json:"app" def:"web"`
}

// String is the report without its secrets.
func (in reportInput) String() string {
	line := func(text string, most int) string { return cmp.Or(logs.OneLine(text, most), "-") }
	text := "page (" + line(in.App, 20) + " " + line(in.Version, 40) + "): " + line(in.Where, 200) + ": " + line(in.Message, 300)
	return logs.Mask(strings.TrimSpace(text + "\n" + logs.Cut(in.Stack, 2000)))
}
