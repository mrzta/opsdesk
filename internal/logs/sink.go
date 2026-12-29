// Package logs is the server's own log, which `docker logs` shows, without secrets. log.Print is a warning; a line that
// starts with INFO, NOTICE or ERROR says otherwise.
package logs

import (
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"sync"
	"time"
)

// A page asks every few seconds, so a line that repeats within a minute is written once.
const repeatAfter = time.Minute

type sink struct {
	out         io.Writer
	name, level string
	mu          sync.Mutex
	last        map[string]time.Time
}

// Start sends log.Print to standard error. The level is that of OPSDESK_VPN_LOG_LEVEL.
func Start(name, level string) {
	log.SetFlags(0)
	log.SetOutput(&sink{out: os.Stderr, name: name, level: strings.ToUpper(strings.TrimSpace(level)), last: map[string]time.Time{}})
}

// Notice is a line that is no problem but worth showing: a start, a stop, a new version.
func Notice(format string, args ...any) { log.Print("NOTICE " + fmt.Sprintf(format, args...)) }

func (s *sink) Write(p []byte) (int, error) {
	now, text, level := time.Now(), strings.TrimRight(string(p), "\n"), "WARNING"
	for _, l := range []string{"INFO", "NOTICE", "ERROR"} {
		if rest, ok := strings.CutPrefix(text, l+" "); ok {
			text, level = rest, l
		}
	}
	if strings.HasPrefix(text, "http: TLS handshake error") { // somebody who only looked whether a port is open
		level = "INFO"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if level == "INFO" && s.level != "INFO" && s.level != "DEBUG" || now.Sub(s.last[text]) < repeatAfter {
		return len(p), nil
	}
	if len(s.last) > 500 {
		clear(s.last)
	}
	s.last[text] = now
	_, _ = fmt.Fprintf(s.out, "%s,%03d %s %s [-] %s\n", now.Format("2006-01-02 15:04:05"), now.Nanosecond()/1e6,
		strings.Replace(level, "NOTICE", "INFO", 1), s.name, strings.ReplaceAll(hide(text), "\n", "\n  "))
	return len(p), nil
}
