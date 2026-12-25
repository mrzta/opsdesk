package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"sort"
	"strings"

	"wintray/brand"
)

const maxEntries = 10000

var maxFile int64 = 2 << 30 // a variable so tests can reach it

var errTooBig = errors.New("The file is too large (2 GB at most).")

type pathInput struct {
	Path   string `json:"path"`
	To     string `json:"to"`
	Size   *int64 `json:"size"`
	Offset int64  `json:"offset"`
}

func paths(j *job) (pathInput, string, error) {
	in, err := input[pathInput](j)
	if err != nil {
		return in, "", err
	}
	p, err := CleanPath(in.Path)
	return in, p, err
}

// plain turns an OS error into words, without repeating local details.
func plain(err error) error {
	var pe *fs.PathError
	var le *os.LinkError
	switch {
	case err == nil:
		return nil
	case errors.Is(err, fs.ErrNotExist):
		return errors.New("There is no such file or folder.")
	case errors.Is(err, fs.ErrPermission):
		return errors.New("Windows does not allow this account to do that.")
	case errors.Is(err, fs.ErrExist):
		return errors.New("Something with that name already exists.")
	case errors.As(err, &pe):
		return errors.New("Windows could not do that: " + pe.Err.Error())
	case errors.As(err, &le):
		return errors.New("Windows could not do that: " + le.Err.Error())
	}
	return err
}

func (a *Agent) entry(name, local string, info fs.FileInfo) map[string]any {
	kind := "file"
	switch {
	case a.Sys.IsLink(local):
		kind = "link"
	case info.IsDir():
		kind = "dir"
	}
	return map[string]any{"name": name, "type": kind, "size": info.Size(), "mtime": info.ModTime().Unix()}
}

func (a *Agent) list(ctx context.Context, j *job) (any, string, error) {
	in, err := input[pathInput](j)
	if err != nil {
		return nil, "", err
	}
	if in.Path == "" {
		entries := []map[string]any{}
		drives := append([]string(nil), a.Sys.Drives()...)
		sort.Slice(drives, func(i, k int) bool { return strings.ToLower(drives[i]) < strings.ToLower(drives[k]) })
		for _, drive := range drives {
			name := strings.ToUpper(drive)
			if len(name) == 1 {
				name += ":"
			}
			entries = append(entries, map[string]any{"name": name, "type": "dir", "size": int64(0), "mtime": int64(0)})
		}
		return map[string]any{"path": "", "entries": entries, "truncated": false}, "", nil
	}
	p, err := CleanPath(in.Path)
	if err != nil {
		return nil, "", err
	}
	local := a.Sys.Local(p)
	dir, err := os.Open(local)
	if err != nil {
		return nil, p, plain(err)
	}
	defer dir.Close()
	found, err := dir.ReadDir(maxEntries + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, p, plain(err)
	}
	truncated := len(found) > maxEntries
	if truncated {
		found = found[:maxEntries]
	}
	sort.Slice(found, func(i, k int) bool { return strings.ToLower(found[i].Name()) < strings.ToLower(found[k].Name()) })
	entries := []map[string]any{}
	for _, d := range found {
		if ctx.Err() != nil {
			return nil, p, ctx.Err()
		}
		info, err := d.Info()
		if err != nil {
			continue
		}
		entries = append(entries, a.entry(d.Name(), local+string(os.PathSeparator)+d.Name(), info))
	}
	return map[string]any{"path": p, "entries": entries, "truncated": truncated}, p, nil
}

func (a *Agent) stat(_ context.Context, j *job) (any, string, error) {
	_, p, err := paths(j)
	if err != nil {
		return nil, "", err
	}
	local := a.Sys.Local(p)
	info, err := os.Lstat(local)
	if err != nil {
		return nil, p, plain(err)
	}
	m := a.entry(info.Name(), local, info)
	m["path"] = p
	return m, p, nil
}

func (a *Agent) read(ctx context.Context, j *job) (any, string, error) {
	in, p, err := paths(j)
	if err != nil {
		return nil, "", err
	}
	if in.Offset < 0 {
		return nil, p, errors.New("The offset is not valid.")
	}
	local := a.Sys.Local(p)
	// Checked before opening, so a pipe or device is never opened.
	info, err := os.Stat(local)
	switch {
	case err != nil:
		return nil, p, plain(err)
	case !info.Mode().IsRegular():
		return nil, p, errors.New("That is not an ordinary file.")
	case info.Size() > maxFile:
		return nil, p, errTooBig
	}
	f, err := os.Open(local)
	if err != nil {
		return nil, p, plain(err)
	}
	defer f.Close()
	if in.Offset > 0 {
		if _, err := f.Seek(in.Offset, io.SeekStart); err != nil {
			return nil, p, plain(err)
		}
	}
	sum := sha256.New()
	buf := make([]byte, pieceSize)
	var total int64
	for seq := 0; ; seq++ {
		n, err := io.ReadFull(f, buf)
		if n > 0 {
			total += int64(n)
			if total > maxFile {
				return nil, p, errTooBig
			}
			sum.Write(buf[:n])
			if err := a.post(ctx, fmt.Sprintf("/api/agent/data/%s?seq=%d", j.ID, seq), "application/octet-stream", buf[:n]); err != nil {
				return nil, p, err
			}
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return map[string]any{"size": total, "sha256": hex.EncodeToString(sum.Sum(nil))}, p, nil
		}
		if err != nil {
			return nil, p, plain(err)
		}
	}
}

// write downloads to a temporary file next to the target and renames it into place only
// when all of it arrived, so a failure leaves the original as it was.
func (a *Agent) write(ctx context.Context, j *job) (any, string, error) {
	in, p, err := paths(j)
	if err != nil {
		return nil, "", err
	}
	if isRoot(p) {
		return nil, p, errors.New("That is a drive, not a file.")
	}
	if in.Size != nil && (*in.Size < 0 || *in.Size > maxFile) {
		return nil, p, errTooBig
	}
	local := a.Sys.Local(p)
	if info, err := os.Lstat(local); err == nil && !info.Mode().IsRegular() {
		return nil, p, errors.New("Only an ordinary file can be replaced.")
	}
	tmp, err := os.CreateTemp(a.Sys.Local(parent(p)), "."+brand.This.ID+"-*.part")
	if err != nil {
		return nil, p, plain(err)
	}
	defer func() {
		tmp.Close()
		_ = os.Remove(tmp.Name()) // gone already after a successful rename
	}()
	sum := sha256.New()
	var total int64
	for seq := 0; ; seq++ {
		data, err := a.piece(ctx, j.ID, seq)
		if err != nil {
			return nil, p, err
		}
		if data == nil {
			break
		}
		total += int64(len(data))
		if total > maxFile {
			return nil, p, errTooBig
		}
		sum.Write(data)
		if _, err := tmp.Write(data); err != nil {
			return nil, p, plain(err)
		}
	}
	if in.Size != nil && total != *in.Size {
		return nil, p, errors.New("Not all of the file arrived, or too much of it.")
	}
	if err := tmp.Sync(); err != nil {
		return nil, p, plain(err)
	}
	if err := tmp.Close(); err != nil {
		return nil, p, plain(err)
	}
	if ctx.Err() != nil {
		return nil, p, ctx.Err()
	}
	if err := os.Rename(tmp.Name(), local); err != nil {
		return nil, p, plain(err)
	}
	return map[string]any{"size": total, "sha256": hex.EncodeToString(sum.Sum(nil))}, p, nil
}

// piece fetches one piece of at most 1 MB; nil means the server has no more.
func (a *Agent) piece(ctx context.Context, id string, seq int) ([]byte, error) {
	resp, err := a.Client.AgentRequest(ctx, http.MethodGet, fmt.Sprintf("/api/agent/data/%s?seq=%d", id, seq), "", nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNoContent {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, answered(resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, pieceSize+1))
	if err != nil {
		return nil, errors.New("The connection was cut while the file was arriving.")
	}
	if len(data) == 0 || len(data) > pieceSize {
		return nil, errors.New(brand.This.Name + " sent a piece of the wrong size.")
	}
	return data, nil
}

func (a *Agent) mkdir(_ context.Context, j *job) (any, string, error) {
	_, p, err := paths(j)
	if err != nil {
		return nil, "", err
	}
	return map[string]any{}, p, plain(os.Mkdir(a.Sys.Local(p), 0o755))
}

func (a *Agent) rename(_ context.Context, j *job) (any, string, error) {
	in, from, err := paths(j)
	if err != nil {
		return nil, "", err
	}
	to, err := CleanPath(in.To)
	if err != nil {
		return nil, from, err
	}
	detail := from + " to " + to
	if isRoot(from) || isRoot(to) {
		return nil, detail, errors.New("A drive cannot be renamed.")
	}
	// Never over something else; a change of upper and lower case is the same file.
	if _, err := os.Lstat(a.Sys.Local(to)); err == nil && !strings.EqualFold(from, to) {
		return nil, detail, plain(fs.ErrExist)
	}
	return map[string]any{}, detail, plain(os.Rename(a.Sys.Local(from), a.Sys.Local(to)))
}

func (a *Agent) remove(_ context.Context, j *job) (any, string, error) {
	_, p, err := paths(j)
	if err != nil {
		return nil, "", err
	}
	if isRoot(p) {
		return nil, p, errors.New("A whole drive cannot be deleted.")
	}
	for dir := parent(p); !isRoot(dir); dir = parent(dir) {
		if a.Sys.IsLink(a.Sys.Local(dir)) {
			return nil, p, errors.New("The path goes through a link. Delete it at its real place.")
		}
	}
	local := a.Sys.Local(p)
	if _, err := os.Lstat(local); err != nil {
		return nil, p, plain(err)
	}
	if a.Sys.IsLink(local) {
		// Only the link itself goes; what it points at is not touched.
		return map[string]any{"recycled": false}, p, plain(os.Remove(local))
	}
	return map[string]any{"recycled": true}, p, plain(a.Sys.Recycle(local))
}
