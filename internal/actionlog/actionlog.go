// Package actionlog implements the single-line append-only action log
// matching opsdesk/services/actionlog.py. Extra fields are written in call order.
package actionlog

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

var breaksRe = regexp.MustCompile(`[\s\x00-\x1f\x7f-\x9f]+`)

func oneLine(v any) string {
	return breaksRe.ReplaceAllString(fmt.Sprint(v), " ")
}

// Field is an ordered key=value pair appended to an action log line.
type Field struct {
	Key   string
	Value any
}

// Logger writes one timestamped key=value line per action.
type Logger struct {
	Path   string
	Stderr io.Writer
	Now    func() time.Time
	mu     sync.Mutex
}

// Record appends one line to Path preserving extra field order.
// On write failure it logs to Stderr instead of returning an error.
func (l *Logger) Record(action, user, ip, client, result string, extra ...Field) {
	if result == "" {
		result = "ok"
	}
	nowFn := l.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	ts := nowFn().Format(time.RFC3339)

	parts := []string{
		ts,
		"user=" + oneLine(user),
		"ip=" + oneLine(ip),
		"action=" + action,
	}
	if client != "" {
		parts = append(parts, "client="+oneLine(client))
	}
	for _, f := range extra {
		parts = append(parts, f.Key+"="+oneLine(f.Value))
	}
	res := oneLine(result)
	if len(res) > 200 {
		res = res[:200]
	}
	parts = append(parts, "result="+res)
	line := strings.Join(parts, " ") + "\n"

	l.mu.Lock()
	defer l.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(l.Path), 0o755); err == nil {
		f, err := os.OpenFile(l.Path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err == nil {
			_, wErr := f.WriteString(line)
			_ = f.Close()
			if wErr == nil {
				return
			}
			err = wErr
		}
		l.writeFallback(err, line)
		return
	} else {
		l.writeFallback(err, line)
	}
}

func (l *Logger) writeFallback(err error, line string) {
	w := l.Stderr
	if w == nil {
		w = os.Stderr
	}
	_, _ = fmt.Fprintf(w, "action log unwritable (%v): %s", err, line)
}
