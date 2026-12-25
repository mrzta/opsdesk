package update

import (
	"bytes"
	"encoding/binary"
	"strings"
	"unicode/utf16"
)

// Reasons are the lines just before the place where Windows Installer's own log says that it gave up.
func Reasons(log []byte) []string {
	text := string(log)
	if bytes.HasPrefix(log, []byte{0xFF, 0xFE}) {
		units := make([]uint16, len(log)/2-1)
		for i := range units {
			units[i] = binary.LittleEndian.Uint16(log[2+2*i:])
		}
		text = string(utf16.Decode(units))
	}
	var lines []string
	for line := range strings.Lines(text) {
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		lines = append(lines, line)
		// Return value 3: the action failed. In a Windows that is not English it is the end of the log.
		if strings.HasPrefix(line, "Action ended") && strings.HasSuffix(line, " 3.") {
			break
		}
	}
	return lines[max(0, len(lines)-6):]
}
