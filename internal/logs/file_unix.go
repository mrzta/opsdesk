//go:build unix

package logs

import (
	"os"
	"path/filepath"
	"strconv"
	"syscall"
)

// openPlain never follows a link and never waits for a pipe that somebody put there.
func openPlain(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // the configured log
}

const systemMost = 1 << 20

// appendSystem adds a line to system.log. The web interface's user may write in that folder, so the file is never
// reached through a link and never a pipe that somebody would have to read. At 1 MB it becomes the one older copy.
func appendSystem(path, line string) error {
	open := func() (*os.File, os.FileInfo, error) {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o640) //nolint:gosec // the configured log
		if err != nil {
			return nil, nil, err
		}
		st, err := f.Stat()
		if err == nil && !st.Mode().IsRegular() {
			err = os.ErrInvalid
		}
		if err != nil {
			_ = f.Close()
			return nil, nil, err
		}
		return f, st, nil
	}
	f, st, err := open()
	if err != nil {
		return err
	}
	if st.Size() > 0 && st.Size()+int64(len(line)) > systemMost {
		// Two processes write here. Only the one with the file's lock moves it, and only while it is still that file.
		if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) == nil {
			if now, err := os.Lstat(path); err == nil && os.SameFile(now, st) {
				_ = os.Rename(path, path+".1")
			}
		}
		_ = f.Close()
		if f, _, err = open(); err != nil {
			return err
		}
	}
	defer f.Close()
	if dir, err := os.Stat(filepath.Dir(path)); err == nil { // the folder's group reads it
		if s, ok := dir.Sys().(*syscall.Stat_t); ok {
			_ = f.Chown(-1, int(s.Gid))
		}
	}
	_, err = f.WriteString(line)
	return err
}

func fileID(st os.FileInfo) string {
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		return strconv.FormatUint(uint64(s.Ino), 10) //nolint:unconvert // not 64 bits everywhere
	}
	return ""
}
