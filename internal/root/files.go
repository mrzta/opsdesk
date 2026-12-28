package root

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func exists(path string) bool { _, err := os.Stat(path); return err == nil }

// readText is a file's text, or "" when there is none.
func readText(path string) string { data, _ := os.ReadFile(path); return string(data) }

// readJSON fills v and says whether the file was there and could be read.
func readJSON(path string, v any) bool {
	data, err := os.ReadFile(path)
	return err == nil && json.Unmarshal(data, v) == nil
}

func readPID(path string) int { n, _ := strconv.Atoi(strings.TrimSpace(readText(path))); return n }

// parseKV reads KEY=value lines.
func parseKV(text string) map[string]string {
	out := map[string]string{}
	for line := range strings.Lines(text) {
		line = strings.TrimSpace(line)
		if key, value, ok := strings.Cut(line, "="); ok && line[0] != '#' {
			out[strings.TrimSpace(key)] = strings.Trim(strings.Trim(strings.TrimSpace(value), `"`), "'")
		}
	}
	return out
}

func readKV(path string) map[string]string { return parseKV(readText(path)) }

// writeNew replaces a file whole, or makes it: root's, with this mode.
func writeNew(path, text string, mode fs.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // private folders are made before
		return err
	}
	return replace(path, text, func(tmp string) error { return os.Chmod(tmp, mode) })
}

// writeOver replaces a file whole and keeps its owner and mode.
func writeOver(path, text string) error {
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	return replace(path, text, func(tmp string) error { return sameOwner(tmp, st) })
}

// sameOwner gives path the owner and mode of another file.
func sameOwner(path string, st fs.FileInfo) error {
	return errors.Join(chownLike(path, st), os.Chmod(path, st.Mode()))
}

func writeJSON(path string, v any, mode fs.FileMode) error {
	data, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return err
	}
	return writeNew(path, string(data)+"\n", mode)
}

func replace(path, text string, prepare func(tmp string) error) error {
	tmp, err := stage(path, text, prepare)
	if err != nil {
		return err
	}
	if err = os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
	}
	return err
}

// stage writes what a file will hold next to it; a rename then puts it in place.
func stage(path, text string, prepare func(tmp string) error) (tmp string, err error) {
	f, err := os.CreateTemp(filepath.Dir(path), ".opsdesk-vpn-") // only root reads it until it is prepared
	if err != nil {
		return "", err
	}
	_, err = f.WriteString(text)
	if err = errors.Join(err, f.Sync(), f.Close()); err == nil {
		err = prepare(f.Name())
	}
	if err != nil {
		_ = os.Remove(f.Name())
	}
	return f.Name(), err
}

// removeFile is fine with one that is gone already.
func removeFile(path string) error {
	if err := os.Remove(path); !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// regular is an ordinary file and no link, which somebody else may have put there.
func regular(path string) bool { st, err := os.Lstat(path); return err == nil && st.Mode().IsRegular() }

// putBack puts every file back as it was (or away) when the change fails.
func putBack(paths []string, change func() error) error {
	type old struct {
		text string
		st   fs.FileInfo
	}
	before := map[string]old{}
	for _, p := range paths {
		st, err := os.Stat(p)
		if err == nil {
			var data []byte
			if data, err = os.ReadFile(p); err == nil {
				before[p] = old{string(data), st}
			}
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	err := change()
	if err == nil {
		return nil
	}
	for _, p := range paths {
		if o, had := before[p]; had {
			_ = replace(p, o.text, func(tmp string) error { return sameOwner(tmp, o.st) })
		} else {
			_ = removeFile(p)
		}
	}
	return err
}

// allOrNothing is putBack for the files that WireGuard reads too: it gets them again as they were.
func (c *Call) allOrNothing(paths []string, change func() error) error {
	err := putBack(paths, change)
	if err == nil {
		return nil
	}
	_ = c.load() // server.conf may be one of them
	_ = c.syncWireGuard()
	return nothingChanged(err)
}
