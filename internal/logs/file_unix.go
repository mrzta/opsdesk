//go:build unix

package logs

import (
	"os"
	"strconv"
	"syscall"
)

// openPlain never follows a link and never waits for a pipe that somebody put there.
func openPlain(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // the configured log
}

func fileID(st os.FileInfo) string {
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		return strconv.FormatUint(uint64(s.Ino), 10) //nolint:unconvert // not 64 bits everywhere
	}
	return ""
}
