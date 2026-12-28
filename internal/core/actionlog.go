package core

import (
	"errors"
	"fmt"
	"log"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

// ActionLog is a line for everything somebody did.
type ActionLog struct {
	Path string
	mu   sync.Mutex
}

// Field is one more thing to say in it.
type Field struct {
	Key   string
	Value any
}

type field = Field

var breaks = regexp.MustCompile(`[\s\x00-\x1f\x7f-\x9f]+`)

func oneLine(v any) string { return breaks.ReplaceAllString(fmt.Sprint(v), " ") }

// Record writes one. An empty client is left out, and an empty result is "ok".
func (l *ActionLog) Record(action, user, ip, client, result string, extra ...Field) {
	parts := []string{time.Now().Format(time.RFC3339), "user=" + oneLine(user), "ip=" + oneLine(ip), "action=" + action}
	if client != "" {
		parts = append(parts, "client="+oneLine(client))
	}
	for _, f := range extra {
		parts = append(parts, f.Key+"="+oneLine(f.Value))
	}
	result = oneLine(shown(result, "ok"))
	line := strings.Join(append(parts, "result="+result[:min(len(result), 200)]), " ") + "\n"
	l.mu.Lock()
	defer l.mu.Unlock()
	l.shorten()
	f, err := os.OpenFile(l.Path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err == nil {
		_, err = f.WriteString(line)
		err = errors.Join(err, f.Close())
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "action log unwritable (%v): %s", err, line)
	}
}

const logMost = 5 << 20

// shorten makes a full log the one older copy. The file itself stays: it is root's, who writes in it too, and nobody
// else can move it out of that folder.
func (l *ActionLog) shorten() {
	st, err := os.Stat(l.Path)
	if err != nil || st.Size() < logMost {
		return
	}
	data, err := os.ReadFile(l.Path)
	if err == nil {
		err = os.WriteFile(l.Path+".1", data, 0o600)
	}
	if err == nil {
		err = os.Truncate(l.Path, 0)
	}
	if err != nil {
		log.Printf("the action log is full, and cannot be emptied: %v", err)
	}
}
