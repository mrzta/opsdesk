package win

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"wintray/internal/logship"
	"wintray/internal/vpn/wire"
)

const (
	maxServiceLogBytes = 16 << 10
	maxServiceLogLines = 80
)

// serviceLogGen is a stable name for a log file generation: the hash of its first complete
// line. It does not change as the file grows.
func serviceLogGen(path string) (exists bool, size int64, gen string) {
	f, err := os.Open(path)
	if err != nil {
		return false, 0, ""
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || fi.IsDir() {
		return false, 0, ""
	}
	br := bufio.NewReaderSize(f, 4096)
	line, err := br.ReadString('\n')
	if err != nil || !strings.HasSuffix(line, "\n") {
		return true, fi.Size(), ""
	}
	sum := sha256.Sum256([]byte(line))
	return true, fi.Size(), "s" + hex.EncodeToString(sum[:8])
}

// readServiceLog returns lines from service.log.old and service.log after the app's saved
// position. The lines are cut and cleaned here, before they cross the pipe.
func readServiceLog(f files, gen string, offset int64) []wire.LogLine {
	serviceLogMu.Lock()
	defer serviceLogMu.Unlock()

	oldPath := filepath.Join(f.dir, "service.log.old")
	curPath := filepath.Join(f.dir, "service.log")
	oldEx, oldSz, oldGen := serviceLogGen(oldPath)
	curEx, curSz, curGen := serviceLogGen(curPath)

	type part struct {
		path string
		gen  string
		off  int64
	}
	var parts []part
	switch {
	case gen != "" && oldEx && oldSz > 0 && oldGen == gen:
		parts = append(parts, part{oldPath, oldGen, offset})
		if curEx && curSz > 0 && curGen != "" {
			parts = append(parts, part{curPath, curGen, 0})
		}
	case gen != "" && curEx && curSz > 0 && curGen == gen:
		parts = append(parts, part{curPath, curGen, offset})
	default:
		// First run, or the generation we remembered is gone: read both files from the start.
		if oldEx && oldSz > 0 && oldGen != "" {
			parts = append(parts, part{oldPath, oldGen, 0})
		}
		if curEx && curSz > 0 && curGen != "" {
			parts = append(parts, part{curPath, curGen, 0})
		}
	}

	now := time.Now()
	var out []wire.LogLine
	total := 0
	for _, p := range parts {
		if len(out) >= maxServiceLogLines || total >= maxServiceLogBytes {
			break
		}
		lines, used := readServiceLogPart(p.path, p.gen, p.off, now, maxServiceLogLines-len(out), maxServiceLogBytes-total)
		out = append(out, lines...)
		total += used
	}
	return out
}

func readServiceLogPart(path, gen string, offset int64, now time.Time, maxLines, maxBytes int) ([]wire.LogLine, int) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || fi.IsDir() {
		return nil, 0
	}
	if offset < 0 {
		offset = 0
	}
	if offset > fi.Size() {
		return nil, 0
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return nil, 0
	}
	br := bufio.NewReaderSize(f, 32<<10)
	pos := offset
	var out []wire.LogLine
	used := 0
	for len(out) < maxLines && used < maxBytes {
		raw, err := br.ReadString('\n')
		if len(raw) == 0 && err != nil {
			break
		}
		if !strings.HasSuffix(raw, "\n") {
			// An unfinished last line is read again once the service has written its newline.
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				break
			}
			break
		}
		end := pos + int64(len(raw))
		pos = end
		at, msg := logship.ParseLine(strings.TrimRight(raw, "\r\n"), now)
		text := logship.CleanText(msg)
		if strings.TrimSpace(text) == "" {
			if errors.Is(err, io.EOF) {
				break
			}
			continue
		}
		if len(out) > 0 && used+len(text) > maxBytes {
			break
		}
		out = append(out, wire.LogLine{Gen: gen, Offset: end, At: at, Text: text})
		used += len(text)
		if errors.Is(err, io.EOF) {
			break
		}
	}
	return out, used
}
