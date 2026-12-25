package agent

import (
	"sync"

	"wintray/internal/logfile"
)

const maxLogBytes = 512 << 10

// Log is the local record of what the server asked this PC to do. It never holds file
// contents, terminal input or output, or the token. A nil *Log writes nothing.
type Log struct {
	Path string
	mu   sync.Mutex
}

// Printf adds one line. When the file is full it is kept once as ".old".
func (l *Log) Printf(format string, args ...any) {
	if l == nil || l.Path == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	lg, err := logfile.OpenSize(l.Path, maxLogBytes)
	if err != nil {
		return
	}
	defer lg.Close()
	lg.Logf(format, args...)
}
