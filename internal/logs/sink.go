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

// The server's own log. log.Print is a warning; a line that starts with INFO, NOTICE or ERROR says otherwise.
// All of it goes to the container's log; warnings, errors and notices are kept in the store as well. A page asks
// every few seconds, so a line that repeats within a minute is written once.

const (
	repeatAfter = time.Minute
	waiting     = 2000 // lines; more are dropped, because a request never waits for the log
)

// Sink is where log.Print writes.
type Sink struct {
	out     io.Writer
	name    string
	file    string // the root helper's own file
	level   string
	version string
	queue   chan Entry
	done    chan struct{}
	mu      sync.Mutex
	last    map[string]time.Time
}

// Start sends log.Print to standard error and, unless store is nil, to the store. The level is that of
// OPSDESK_VPN_LOG_LEVEL. Stop writes what is still waiting.
func Start(store *Store, version, level string) (stop func()) {
	s := &Sink{out: os.Stderr, name: "opsdesk", version: version, level: strings.ToUpper(strings.TrimSpace(level)), last: map[string]time.Time{}}
	log.SetFlags(0)
	log.SetOutput(s)
	if store == nil {
		return func() {}
	}
	s.queue, s.done = make(chan Entry, waiting), make(chan struct{})
	go func() {
		defer close(s.done)
		for e := range s.queue {
			batch := []Entry{e}
			for len(batch) < 100 && len(s.queue) > 0 {
				batch = append(batch, <-s.queue)
			}
			_, _, _ = store.Add(batch, float64(time.Now().Unix()), nil)
		}
	}()
	return func() {
		log.SetOutput(os.Stderr)
		s.mu.Lock()
		close(s.queue)
		s.queue = nil
		s.mu.Unlock()
		<-s.done
	}
}

// StartHelper is for the root helper, which may not touch the store: its lines go to standard error and to a file
// that the web interface reads (ReadSystem).
func StartHelper(file, level string) {
	log.SetFlags(0)
	log.SetOutput(&Sink{
		out: os.Stderr, name: "opsdesk.helper", file: file, level: strings.ToUpper(strings.TrimSpace(level)), last: map[string]time.Time{},
	})
}

// Notice is a line that is no problem but worth keeping: a start, a stop, a new version.
func Notice(format string, args ...any) { log.Print("NOTICE " + fmt.Sprintf(format, args...)) }

func (s *Sink) Write(p []byte) (int, error) {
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
	if now.Sub(s.last[text]) < repeatAfter {
		return len(p), nil
	}
	if len(s.last) > 500 {
		clear(s.last)
	}
	s.last[text] = now
	if level != "INFO" || s.level == "INFO" || s.level == "DEBUG" {
		shown := strings.Replace(level, "NOTICE", "INFO", 1)
		line := fmt.Sprintf("%s,%03d %s %s [-] %s\n", now.Format("2006-01-02 15:04:05"), now.Nanosecond()/1e6, shown, s.name, strings.ReplaceAll(MaskCodes(text), "\n", "\n  "))
		_, _ = io.WriteString(s.out, line)
		if s.file != "" {
			_ = appendSystem(s.file, line)
		}
	}
	if kept := map[string]string{"NOTICE": "info", "WARNING": "warn", "ERROR": "error"}[level]; kept != "" && s.queue != nil {
		select {
		case s.queue <- Entry{At: float64(now.UnixMilli()) / 1000, App: "server", Version: s.version, Level: kept, Part: partFor(text), Text: text}:
		default:
		}
	}
	return len(p), nil
}
