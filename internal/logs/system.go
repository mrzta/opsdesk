package logs

import (
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// system.log is what the root helper and the jobs write: they may not touch the log's database, so the web
// application reads their new lines from it every minute.

var lineRe = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:,\d{3})?) ([A-Z]+) ([\w.]+) \[[^\]]*\] (.*)$`)

func partFor(name string) string {
	name = strings.ToLower(name)
	for _, p := range [][]string{
		{"helper", "helper"}, {"update", "update"}, {"jobs", "collect", "jobs"}, {"sign-in", "auth", "signin", "sign-in", "passkey"},
		{"agent", "agent", "stream"}, {"crash", "client"}, {"exit", "online", "link", "exit"}, {"vpn", "vpn", "wireguard"},
	} {
		for _, word := range p[1:] {
			if strings.Contains(name, word) {
				return p[0]
			}
		}
	}
	return "app"
}

func plainLevel(line string) string {
	line = strings.ToLower(line)
	for _, l := range [][]string{{"error", "error", "exception", "traceback"}, {"warn", "fail", "warn", "stopped", "timeout"}} {
		for _, word := range l[1:] {
			if strings.Contains(line, word) {
				return l[0]
			}
		}
	}
	return "info"
}

func parseSystem(text, version string, now float64) []Entry {
	var out []Entry
	trace := false // inside a traceback, whose lines belong to the one before
	for line := range strings.SplitSeq(text, "\n") {
		if line = strings.TrimRight(line, "\r"); line == "" {
			continue
		}
		indented := line[0] == ' ' || line[0] == '\t'
		starts := strings.HasPrefix(line, "Traceback (most recent call last):")
		if m := lineRe.FindStringSubmatch(line); m != nil {
			e := Entry{At: now, App: "server", Version: version, Level: "info", Part: partFor(m[3]), Text: m[4]}
			if at, err := time.ParseInLocation("2006-01-02 15:04:05", m[1], time.Local); err == nil {
				e.At = float64(at.UnixMilli()) / 1000
			}
			switch m[2] {
			case "ERROR", "CRITICAL", "FATAL":
				e.Level = "error"
			case "WARNING":
				e.Level = "warn"
			}
			out, trace = append(out, e), false
		} else if len(out) > 0 && (trace || indented || starts || strings.HasPrefix(line, "During handling") || strings.HasPrefix(line, "The above exception")) {
			out[len(out)-1].Text += "\n" + line
			trace = starts || trace && indented
		} else {
			out = append(out, Entry{At: now, App: "server", Version: version, Level: plainLevel(line), Part: "jobs", Text: line})
			trace = false
		}
	}
	return out
}

// ReadSystem takes the new complete lines of the file. It remembers how far it read and in which file, so that
// one that was moved to path.1 is finished first and the new one starts at its beginning.
func (s *Store) ReadSystem(path, version string, now float64) (int, error) {
	if path == "" {
		return 0, nil
	}
	offset, _ := strconv.ParseInt(s.state("system_log_offset"), 10, 64)
	seen, done := s.state("system_log_inode"), 0
	for _, from := range []string{path + ".1", path} {
		raw, start, id := readNew(from, offset, seen, from != path)
		end := strings.LastIndexByte(raw, '\n') + 1
		if end == 0 {
			continue
		}
		entries := parseSystem(strings.ToValidUTF8(raw[:end], "\uFFFD"), version, now)
		if _, _, err := s.Add(entries, now, map[string]string{
			"system_log_offset": strconv.FormatInt(start+int64(end), 10), "system_log_inode": id,
		}); err != nil {
			return done, err
		}
		done += len(entries)
	}
	return done, nil
}

// readNew is what a file holds after offset, where that starts, and which file it is. moved: only when it is the
// file that was read last time.
func readNew(path string, offset int64, seen string, moved bool) (raw string, start int64, id string) {
	f, err := openPlain(path)
	if err != nil {
		return "", 0, ""
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return "", 0, ""
	}
	id = fileID(st)
	if moved && id != seen {
		return "", 0, ""
	}
	if id != seen || st.Size() < offset {
		offset = 0
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return "", 0, ""
	}
	data, err := io.ReadAll(io.LimitReader(f, 4<<20))
	if err != nil {
		return "", 0, ""
	}
	return string(data), offset, id
}
