// Package logfile writes the small app log: at most 1 MB, with one older copy beside it.
package logfile

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// MaxBytes is the size one log file may reach before it is rotated to .old.
const MaxBytes = 1024 * 1024

const maxLine = 500

// maxStack is how much of one stack trace is written, so one crash cannot fill the log.
const maxStack = 8 * 1024

// Logger is safe for the UI thread and the background goroutines.
type Logger struct {
	mu     sync.Mutex
	path   string
	max    int64
	size   int64
	f      *os.File
	closed bool
}

// Open opens or creates the log file, making its private folder if needed.
func Open(path string) (*Logger, error) {
	return open(path, MaxBytes)
}

// OpenSize is Open with another size limit, for logs that keep less.
func OpenSize(path string, max int64) (*Logger, error) {
	return open(path, max)
}

func open(path string, max int64) (*Logger, error) {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close() // the Stat error is the one returned; nothing was written
		return nil, err
	}
	return &Logger{path: path, max: max, size: fi.Size(), f: f}, nil
}

func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			return ' '
		case r < 0x20 || r == 0x7f:
			return -1
		default:
			return r
		}
	}, s)
	if len(s) > maxLine {
		s = s[:maxLine]
	}
	return s
}

// Logf writes one line. Callers pass only safe words (path-only for URLs), never content.
func (l *Logger) Logf(format string, a ...any) {
	if l == nil {
		return
	}
	msg := clean(fmt.Sprintf(format, a...))
	l.mu.Lock()
	defer l.mu.Unlock()
	l.write(msg)
}

// Stack writes a heading line and then the stack trace below it, one line per stack line,
// at most maxStack bytes, so a crash can be found again later.
func (l *Logger) Stack(heading string, stack []byte) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.write(clean(heading))
	left := maxStack
	for _, line := range strings.Split(string(stack), "\n") {
		line = clean(line)
		if strings.TrimSpace(line) == "" {
			continue
		}
		left -= len(line)
		if left < 0 {
			l.write("  (stack cut short)")
			return
		}
		l.write("  " + line)
	}
}

// write adds one cleaned line. The caller holds l.mu.
func (l *Logger) write(msg string) {
	if l.closed {
		return
	}
	if l.f == nil && !l.reopen() {
		return
	}
	prefix := time.Now().Format("2006-01-02 15:04:05") + " "
	if int64(len(prefix)+len(msg)+1) > l.max {
		room := int(l.max) - len(prefix) - 1
		if room < 0 {
			room = 0
		}
		if len(msg) > room {
			msg = msg[:room]
		}
	}
	line := prefix + msg + "\n"
	if l.size > 0 && l.size+int64(len(line)) > l.max {
		l.rotate()
	}
	if l.f == nil && !l.reopen() {
		return
	}
	n, err := l.f.WriteString(line)
	l.size += int64(n)
	if err != nil {
		// The log is the place failures are reported, so there is nowhere else to say it.
		// Closing lets the next line open the file again (a full disk may have room by then).
		_ = l.f.Close()
		l.f = nil
	}
}

// reopen opens the log again after a failed rotation or write. The caller holds l.mu.
func (l *Logger) reopen() bool {
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close() // not usable either way; the next line tries again
		return false
	}
	l.f, l.size = f, fi.Size()
	return true
}

// rotate keeps one older copy. Failures here cannot be logged (this is the log); the worst
// case is that the older copy is lost, and the size limit still holds because the file is
// opened again empty. If even that fails, write opens it again for appending.
func (l *Logger) rotate() {
	old := l.path + ".old"
	_ = l.f.Close()
	l.f = nil
	_ = os.Remove(old)
	_ = os.Rename(l.path, old)
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return
	}
	l.f = f
	l.size = 0
}

// Close flushes and closes the log file.
func (l *Logger) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	if l.f == nil {
		return nil
	}
	err := l.f.Close()
	l.f = nil
	return err
}
