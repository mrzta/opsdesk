package win

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"unsafe"

	"golang.org/x/sys/windows"

	"wintray/brand"
	"wintray/internal/vpn/wire"
)

// The names of the person's other devices are in Windows' own list, the hosts file, while the VPN is wanted. So nobody has to be
// asked for them: not the server, and not the exit node, which does not know them.

const hostsMost = 4 << 20

// self is what this PC is called: no other device gets that word for itself here.
var self = func() string { name, _ := os.Hostname(); return wire.Self(name) }()

// hostsFile is Windows' own. A test has one of its own.
var hostsFile = func() (string, error) {
	dir, err := windows.GetSystemDirectory()
	return filepath.Join(dir, "drivers", "etc", "hosts"), err
}

func hostsMarks() (begin, end string) {
	return "# " + brand.This.Full + ": your devices. This part goes when the VPN disconnects.", "# " + brand.This.Full + ": end"
}

// withNames is the file with these names in our part of it, or without that part. The rest stays as it is, to the byte.
func withNames(old []byte, names map[string]string) ([]byte, error) {
	if bytes.IndexByte(old, 0) >= 0 {
		return nil, errors.New("Windows' list of names has a form that this app does not know")
	}
	begin, end := hostsMarks()
	ours := regexp.MustCompile(`^` + regexp.QuoteMeta(begin) + `(\r?\n[0-9.]+ [a-z0-9.-]+( [a-z0-9-]+)?)*(\r?\n)?`)
	rest := slices.Clone(old)
	for {
		i := bytes.Index(rest, []byte(begin))
		if i < 0 {
			break
		}
		from := i
		if bytes.HasSuffix(rest[:i], []byte("\r\n")) && bytes.HasPrefix(rest[i+len(begin):], []byte("\r\n#+")) { // the line before had no end of its own
			from -= 2
		}
		j := bytes.Index(rest[i:], []byte(end))
		if j < 0 { // cut in the middle by somebody: only what is surely ours goes
			rest = slices.Delete(rest, i, i+len(ours.Find(rest[i:])))
			continue
		}
		to := i + j + len(end)
		if bytes.HasPrefix(rest[to:], []byte("\r\n")) {
			to += 2
		}
		rest = slices.Delete(rest, from, to)
	}
	if len(names) == 0 {
		return rest, nil
	}
	out := bytes.NewBuffer(rest)
	open := len(rest) > 0 && rest[len(rest)-1] != '\n'
	if open {
		out.WriteString("\r\n")
	}
	out.WriteString(begin + "\r\n")
	if open {
		out.WriteString("#+ the line above this part had no end\r\n")
	}
	for _, name := range slices.Sorted(maps.Keys(names)) {
		out.WriteString(wire.HostsLine(names[name], name, self) + "\r\n")
	}
	out.WriteString(end + "\r\n")
	return out.Bytes(), nil
}

// Names makes these the names in Windows' list, and no others of ours.
func (e *Engine) Names(names map[string]string) error {
	path, err := hostsFile()
	if err != nil {
		return err
	}
	st, err := os.Stat(path)
	if err == nil && st.Size() > hostsMost {
		return errors.New("Windows' list of names is too long to change")
	}
	old, err := os.ReadFile(path)
	missing := errors.Is(err, os.ErrNotExist)
	if err != nil && !missing {
		return fmt.Errorf("Windows' list of names could not be read: %w", err)
	}
	text, err := withNames(old, names)
	if err != nil || bytes.Equal(text, old) {
		return err
	}
	// Beside it first, and then in its place in one step: whatever happens, a whole file is there.
	next := path + ".opsdesk"
	if err := os.WriteFile(next, text, 0o644); err != nil { //nolint:gosec // everybody may read it
		return fmt.Errorf("Windows' list of names could not be written: %w", err)
	}
	if missing {
		err = os.Rename(next, path)
	} else {
		err = replaceFile(path, next)
	}
	if err != nil {
		_ = os.Remove(next)
		return fmt.Errorf("Windows' list of names could not be changed: %w", err)
	}
	if flushDNS.Find() == nil {
		flushDNS.Call()
	}
	return nil
}

var replaceFileW = windows.NewLazySystemDLL("kernel32.dll").NewProc("ReplaceFileW")

// replaceFile puts next in the place of path. The rights of path stay.
func replaceFile(path, next string) error {
	to, err1 := windows.UTF16PtrFromString(path)
	from, err2 := windows.UTF16PtrFromString(next)
	if err := errors.Join(err1, err2); err != nil {
		return err
	}
	if r, _, err := replaceFileW.Call(uintptr(unsafe.Pointer(to)), uintptr(unsafe.Pointer(from)), 0, 0, 0, 0); r == 0 {
		return err
	}
	return nil
}
