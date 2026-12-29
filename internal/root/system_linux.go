package root

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"syscall"
)

// lock takes the lock that every change holds. Without wait it says at once that another one has it (nil, nil).
func lock(path string, wait bool) (unlock func(), err error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	how := syscall.LOCK_EX
	if !wait {
		how |= syscall.LOCK_NB
	}
	for err = syscall.EINTR; err == syscall.EINTR; {
		err = syscall.Flock(int(f.Fd()), how)
	}
	if err != nil {
		_ = f.Close()
		if err == syscall.EWOULDBLOCK {
			err = nil
		}
		return nil, err
	}
	return func() { _ = f.Close() }, nil
}

// chownLike gives path the owner of another file.
func chownLike(path string, st fs.FileInfo) error {
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		return os.Chown(path, int(s.Uid), int(s.Gid))
	}
	return nil
}

// openPlain opens a file to read, never through a link. One that is no ordinary file does not hold it up.
func openPlain(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}

// ownedByUs: made by root, so by nobody else.
func ownedByUs(st fs.FileInfo) bool {
	s, ok := st.Sys().(*syscall.Stat_t)
	return ok && int(s.Uid) == os.Geteuid()
}

// stop asks a process to end.
func stop(pid int) {
	if pid > 0 {
		_ = syscall.Kill(pid, syscall.SIGTERM)
	}
}

// readAgain has dnsmasq read its names once more. It goes on meanwhile.
func readAgain(pid int) {
	if pid > 0 {
		_ = syscall.Kill(pid, syscall.SIGHUP)
	}
}

// collect takes the dead programs of this name out of the list of processes. One that puts itself in the background
// gets process 1 as its parent, which this package may be, and so does the process that it made on the way there. For
// anybody else's this does nothing. Not for a program that is still waited for: its result would be lost.
func collect(name string) {
	all, _ := filepath.Glob("/proc/[0-9]*/stat")
	for _, path := range all {
		pid := 0
		if _, err := fmt.Sscanf(readText(path), "%d ("+name+") Z", &pid); err == nil {
			_, _ = syscall.Wait4(pid, nil, syscall.WNOHANG, nil)
		}
	}
}

// peerUID is who is at the other end of the socket.
func peerUID(conn *net.UnixConn) (uid int, err error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return -1, err
	}
	var cred *syscall.Ucred
	e := raw.Control(func(fd uintptr) {
		cred, err = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	})
	if err = errors.Join(e, err); err != nil {
		return -1, err
	}
	return int(cred.Uid), nil
}
