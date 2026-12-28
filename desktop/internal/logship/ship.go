package logship

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"wintray/internal/core"
)

const (
	AppName = "windows"

	maxBatchLines   = 200
	maxBatchBytes   = 256 << 10
	maxPendingBytes = 1 << 20

	defaultTick       = 20 * time.Second
	defaultMinGap     = time.Minute
	defaultRetryFirst = 5 * time.Second
	defaultRetryMax   = 15 * time.Minute
	finalSendTimeout  = 2 * time.Second
)

// FileSource is one log file the app writes itself. The older rotated copy beside it is
// Path + ".old".
type FileSource struct {
	Name   string
	Path   string
	Prefix string // short generation prefix, for example "a"
	Part   string // part used when the line does not name one
}

// RemoteLine is one line the VPN service hands over its pipe, with its file generation and
// the byte offset just past the line.
type RemoteLine struct {
	Gen    string
	Offset int64
	At     float64
	Text   string
}

// ServiceSource reads the VPN service's log over the pipe, because service.log is owned by
// Windows (LocalSystem) and this user must not read it directly.
type ServiceSource struct {
	Name string
	Part string
	Read func(ctx context.Context, gen string, offset int64) ([]RemoteLine, error)
}

// Auth is the app's current server connection. Scope is what the server said about the app
// token; only exit and manage may send log lines.
type Auth struct {
	Settings core.Settings
	Token    string
	Scope    string
	Device   string
}

// Options are how the log shipper is set up. The zero fields get the contract's defaults.
type Options struct {
	Version   string
	Sources   []FileSource
	Service   *ServiceSource
	StatePath string
	Auth      func() Auth
	Now       func() time.Time

	// Tests shorten these; production uses the defaults.
	Tick       time.Duration
	MinGap     time.Duration
	RetryFirst time.Duration
	RetryMax   time.Duration
}

type savedPos struct {
	Gen    string `json:"gen,omitempty"`
	Seq    int64  `json:"seq,omitempty"`
	Head   string `json:"head,omitempty"`
	In     string `json:"in,omitempty"` // "old" or "cur"
	Offset int64  `json:"offset"`
}

type diskState struct {
	Version   int                 `json:"version"`
	ID        string              `json:"id,omitempty"`
	Positions map[string]savedPos `json:"positions"`
}

type pendingLine struct {
	Line   core.LogLine
	Source string
	Pos    savedPos
	Size   int
}

// Shipper tails the log files, keeps unsent lines in a bounded buffer and sends them to the
// app's server with logs.send.
type Shipper struct {
	opts Options

	mu           sync.Mutex
	saved        map[string]savedPos
	read         map[string]savedPos
	pending      []pendingLine
	pendingBytes int
	epoch        uint64
	id           string // new whenever the places start again, so the server never takes new lines for old ones

	// The loop goroutine owns these.
	failures int
	nextSend time.Time

	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
	once   sync.Once
}

// New loads the small state file and makes a shipper. It never contacts the network until
// Start.
func New(opts Options) *Shipper {
	if opts.Tick <= 0 {
		opts.Tick = defaultTick
	}
	if opts.MinGap <= 0 {
		opts.MinGap = defaultMinGap
	}
	if opts.RetryFirst <= 0 {
		opts.RetryFirst = defaultRetryFirst
	}
	if opts.RetryMax <= 0 {
		opts.RetryMax = defaultRetryMax
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	for i := range opts.Sources {
		if opts.Sources[i].Prefix == "" {
			name := opts.Sources[i].Name
			if name == "" {
				name = "f"
			}
			opts.Sources[i].Prefix = strings.ToLower(name[:1])
		}
		if opts.Sources[i].Part == "" {
			opts.Sources[i].Part = "app"
		}
	}
	if opts.Service != nil {
		if opts.Service.Name == "" {
			opts.Service.Name = "service"
		}
		if opts.Service.Part == "" {
			opts.Service.Part = "vpn"
		}
	}
	s := &Shipper{
		opts:  opts,
		id:    newID(),
		saved: map[string]savedPos{},
		read:  map[string]savedPos{},
		done:  make(chan struct{}),
	}
	if opts.StatePath != "" {
		if data, err := os.ReadFile(opts.StatePath); err == nil && len(data) <= 256<<10 {
			var ds diskState
			if json.Unmarshal(data, &ds) == nil && ds.Version == 1 && ds.ID != "" {
				s.id = ds.ID
				for k, v := range ds.Positions {
					s.saved[k] = v
				}
			}
		}
	}
	return s
}

func newID() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b) // never fails
	return hex.EncodeToString(b)
}

func (s *Shipper) gen(src FileSource, seq int64) string {
	return src.Prefix + strconv.FormatInt(seq, 10) + "-" + s.id
}

// Start begins the background loop. Call Close to stop it and make one last send.
func (s *Shipper) Start(parent context.Context) {
	if s == nil {
		return
	}
	s.once.Do(func() {
		if parent == nil {
			parent = context.Background()
		}
		ctx, cancel := context.WithCancel(parent)
		s.mu.Lock()
		s.ctx, s.cancel = ctx, cancel
		s.mu.Unlock()
		go s.run()
	})
}

// Close stops the loop. A last send is attempted within 2 seconds.
func (s *Shipper) Close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	cancel := s.cancel
	s.mu.Unlock()
	if cancel != nil {
		cancel()
		<-s.done
	}
}

// Forget clears all remembered positions and removes the state file ("Forget this server").
func (s *Shipper) Forget() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.epoch++
	s.id = newID()
	s.saved = map[string]savedPos{}
	s.read = map[string]savedPos{}
	s.pending = nil
	s.pendingBytes = 0
	if s.opts.StatePath != "" {
		_ = os.Remove(s.opts.StatePath)
	}
}

// RemoveState removes the remembered place file. Uninstall and forgetting a server call it.
func RemoveState(path string) error {
	if path == "" {
		return nil
	}
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func (s *Shipper) now() time.Time { return s.opts.Now() }

func (s *Shipper) run() {
	defer close(s.done)
	t := time.NewTicker(s.opts.Tick)
	defer t.Stop()
	for {
		s.collect(s.ctx, true)
		if s.ctx.Err() == nil {
			s.maybeSend(s.ctx)
		}
		select {
		case <-s.ctx.Done():
			s.finalSend()
			return
		case <-t.C:
		}
	}
}

func (s *Shipper) finalSend() {
	ctx, cancel := context.WithTimeout(context.Background(), finalSendTimeout)
	defer cancel()
	// Local files are quick; the service pipe was already polled during the normal loop.
	s.collect(ctx, false)
	if ctx.Err() != nil {
		return
	}
	s.sendOnce(ctx)
}

func (s *Shipper) maybeSend(ctx context.Context) {
	s.mu.Lock()
	n := len(s.pending)
	s.mu.Unlock()
	if n == 0 {
		return
	}
	now := s.now()
	if now.Before(s.nextSend) {
		return
	}
	s.sendOnce(ctx)
}

func (s *Shipper) collect(ctx context.Context, includeService bool) {
	s.mu.Lock()
	if ctx.Err() != nil {
		s.mu.Unlock()
		return
	}
	now := s.now()
	dropped := false
	for _, src := range s.opts.Sources {
		if ctx.Err() != nil {
			break
		}
		cur, ok := s.read[src.Name]
		if !ok {
			cur = s.saved[src.Name]
		}
		cur = s.readFileSource(src, cur, now)
		s.read[src.Name] = cur
		if s.dropOldestLocked() {
			dropped = true
		}
	}
	var svc *ServiceSource
	var svcCur savedPos
	var svcEpoch uint64
	if includeService && s.opts.Service != nil && s.opts.Service.Read != nil && ctx.Err() == nil {
		svc = s.opts.Service
		var ok bool
		svcCur, ok = s.read[svc.Name]
		if !ok {
			svcCur = s.saved[svc.Name]
		}
		svcEpoch = s.epoch
	}
	if dropped {
		s.saveStateLocked()
	}
	s.mu.Unlock()

	if svc != nil {
		lines, err := svc.Read(ctx, svcCur.Gen, svcCur.Offset)
		if err == nil && len(lines) > 0 && ctx.Err() == nil {
			s.mu.Lock()
			if s.epoch == svcEpoch {
				cur, ok := s.read[svc.Name]
				if !ok {
					cur = s.saved[svc.Name]
				}
				svcDropped := false
				now = s.now()
				for _, rl := range lines {
					if ctx.Err() != nil {
						break
					}
					if rl.Gen == "" || rl.Offset < 0 {
						continue
					}
					if rl.Gen == cur.Gen && rl.Offset <= cur.Offset {
						continue
					}
					cur = savedPos{Gen: rl.Gen, Offset: rl.Offset}
					at := rl.At
					if at == 0 {
						at = unixFloat(now)
					}
					level, part, text := Classify(rl.Text, svc.Part)
					if strings.TrimSpace(text) == "" || text == "[empty]" {
						continue
					}
					line := core.LogLine{
						Ref:   rl.Gen + ":" + strconv.FormatInt(rl.Offset, 10),
						At:    at,
						Level: level,
						Part:  part,
						Text:  text,
					}
					s.addPendingLocked(pendingLine{
						Line:   line,
						Source: svc.Name,
						Pos:    cur,
						Size:   lineSize(line),
					})
				}
				s.read[svc.Name] = cur
				if s.dropOldestLocked() {
					svcDropped = true
				}
				if svcDropped {
					s.saveStateLocked()
				}
			}
			s.mu.Unlock()
		}
	}
}

func lineSize(l core.LogLine) int {
	raw, err := json.Marshal(l)
	if err != nil {
		return 128
	}
	return len(raw)
}

func (s *Shipper) addPendingLocked(p pendingLine) {
	s.pending = append(s.pending, p)
	s.pendingBytes += p.Size
}

func (s *Shipper) dropOldestLocked() bool {
	changed := false
	for s.pendingBytes > maxPendingBytes && len(s.pending) > 0 {
		p := s.pending[0]
		s.pending[0] = pendingLine{}
		s.pending = s.pending[1:]
		s.pendingBytes -= p.Size
		if s.pendingBytes < 0 {
			s.pendingBytes = 0
		}
		s.saved[p.Source] = p.Pos
		changed = true
	}
	if len(s.pending) == 0 {
		s.pending = nil
	}
	return changed
}

func fileHead(path string) (exists bool, size int64, head string) {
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
	return true, fi.Size(), hex.EncodeToString(sum[:8])
}

func (s *Shipper) readFileSource(src FileSource, cur savedPos, now time.Time) savedPos {
	curPath := src.Path
	oldPath := src.Path + ".old"
	if cur.Gen == "" {
		oldEx, oldSz, oldHead := fileHead(oldPath)
		curEx, curSz, curHead := fileHead(curPath)
		cur = savedPos{Gen: s.gen(src, 1), Seq: 1, Offset: 0, In: "cur"}
		switch {
		case oldEx && (oldSz > 0 || oldHead != ""):
			cur.In, cur.Head = "old", oldHead
		case curEx && (curSz > 0 || curHead != ""):
			cur.Head = curHead
		}
	}

	for pass := 0; pass < 4; pass++ {
		if cur.In == "old" {
			oldEx, _, oldHead := fileHead(oldPath)
			if cur.Head == "" && oldEx && oldHead != "" {
				cur.Head = oldHead
			}
			if !oldEx || (cur.Head != "" && oldHead != cur.Head) {
				curEx, _, curHead := fileHead(curPath)
				if !curEx {
					return cur // wait for the new current file
				}
				cur.Seq++
				cur.Gen = s.gen(src, cur.Seq)
				cur.Head, cur.In, cur.Offset = curHead, "cur", 0
				continue
			}
			atEnd := s.readLinesLocked(oldPath, src, &cur, now, true)
			if !atEnd {
				return cur
			}
			curEx, _, curHead := fileHead(curPath)
			if !curEx {
				return cur // wait for the new current file before starting a new generation
			}
			cur.Seq++
			cur.Gen = s.gen(src, cur.Seq)
			cur.Head, cur.In, cur.Offset = curHead, "cur", 0
			continue
		}

		curEx, curSz, curHead := fileHead(curPath)
		if !curEx {
			oldEx, _, oldHead := fileHead(oldPath)
			if cur.Head != "" && oldEx && oldHead == cur.Head {
				cur.In = "old"
				continue
			}
			return cur // wait quietly for the file to appear (rotation in progress)
		}
		if cur.Head == "" {
			cur.Head = curHead
		} else if curHead != cur.Head || curSz < cur.Offset {
			// The current file was replaced by a rotated one.
			oldEx, _, oldHead := fileHead(oldPath)
			if oldEx && oldHead == cur.Head {
				cur.In = "old"
				continue
			}
			cur.Seq++
			cur.Gen = s.gen(src, cur.Seq)
			cur.Head, cur.In, cur.Offset = curHead, "cur", 0
		}
		s.readLinesLocked(curPath, src, &cur, now, false)
		return cur
	}
	return cur
}

// readLinesLocked reads complete lines from path after cur.Offset. It returns true when it
// reached the end of the file cleanly (or read the partial last line of the older copy).
func (s *Shipper) readLinesLocked(path string, src FileSource, cur *savedPos, now time.Time, allowPartial bool) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	if _, err := f.Seek(cur.Offset, io.SeekStart); err != nil {
		return false
	}
	br := bufio.NewReaderSize(f, 64<<10)
	pos := cur.Offset
	for {
		part, err := br.ReadString('\n')
		if len(part) == 0 && err != nil {
			if errors.Is(err, io.EOF) {
				return true
			}
			return false
		}
		if !strings.HasSuffix(part, "\n") {
			if err != nil && !errors.Is(err, io.EOF) {
				return false
			}
			if !allowPartial {
				return false // an unfinished last line is read next time
			}
		}
		end := pos + int64(len(part))
		pos = end
		cur.Offset = end
		raw := strings.TrimRight(part, "\r\n")
		if strings.TrimSpace(raw) != "" {
			at, msg := ParseLine(raw, now)
			level, partName, text := Classify(msg, src.Part)
			if strings.TrimSpace(text) != "" && text != "[empty]" {
				if cur.Head == "" && cur.Offset == end {
					// The head is set from the file before lines are read; keep the fallback stable.
					sum := sha256.Sum256([]byte(raw + "\n"))
					cur.Head = hex.EncodeToString(sum[:8])
				}
				line := core.LogLine{
					Ref:   cur.Gen + ":" + strconv.FormatInt(end, 10),
					At:    at,
					Level: level,
					Part:  partName,
					Text:  text,
				}
				s.addPendingLocked(pendingLine{
					Line:   line,
					Source: src.Name,
					Pos:    *cur,
					Size:   lineSize(line),
				})
			}
		}
		if err == io.EOF {
			return true
		}
		if err != nil {
			return false
		}
	}
}

func (s *Shipper) saveStateLocked() {
	if s.opts.StatePath == "" {
		return
	}
	ds := diskState{Version: 1, ID: s.id, Positions: s.saved}
	data, err := json.Marshal(ds)
	if err != nil {
		return
	}
	dir := filepath.Dir(s.opts.StatePath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return
		}
	}
	tmp, err := os.CreateTemp(dir, ".logship-*.tmp")
	if err != nil {
		return
	}
	name := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(name)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return
	}
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		cleanup()
		return
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return
	}
	if err := os.Rename(name, s.opts.StatePath); err != nil {
		_ = os.Remove(name)
	}
}

func (s *Shipper) sendOnce(ctx context.Context) bool {
	if s.opts.Auth == nil {
		return false
	}
	auth := s.opts.Auth()
	if auth.Token == "" || strings.TrimSpace(auth.Settings.Address) == "" {
		return false
	}
	scope := strings.ToLower(strings.TrimSpace(auth.Scope))
	if scope != "exit" && scope != "manage" {
		return false
	}

	s.mu.Lock()
	if len(s.pending) == 0 {
		s.mu.Unlock()
		return false
	}
	epoch := s.epoch
	lines := make([]core.LogLine, 0, maxBatchLines)
	used := 96 // envelope overhead
	for _, p := range s.pending {
		if len(lines) >= maxBatchLines {
			break
		}
		sz := p.Size + 1
		if len(lines) > 0 && used+sz > maxBatchBytes {
			break
		}
		if len(lines) == 0 && used+sz > maxBatchBytes {
			break
		}
		lines = append(lines, p.Line)
		used += sz
	}
	if len(lines) == 0 {
		s.mu.Unlock()
		return false
	}
	s.mu.Unlock()

	device := strings.TrimSpace(stripControl(auth.Device))
	device = limitRunes(device, 64)
	if device == "" {
		if host, err := os.Hostname(); err == nil {
			device = limitRunes(strings.TrimSpace(stripControl(host)), 64)
		}
	}
	if device == "" {
		device = "PC"
	}
	version := s.opts.Version
	if version == "" {
		version = "dev"
	}
	payload := core.LogsPayload{
		App:     AppName,
		Version: version,
		Device:  device,
		Lines:   lines,
	}
	// Make sure the encoded body itself never goes over the contract's limit.
	for len(payload.Lines) > 0 {
		raw, err := json.Marshal(payload)
		if err != nil {
			return false
		}
		if len(raw) <= maxBatchBytes {
			break
		}
		payload.Lines = payload.Lines[:len(payload.Lines)-1]
	}
	if len(payload.Lines) == 0 {
		return false
	}

	client, err := core.New(auth.Settings, auth.Token)
	if err != nil {
		return false
	}
	defer client.CloseIdleConnections()
	_, err = client.SendLogs(ctx, payload)
	if err != nil {
		if ctx.Err() != nil {
			return false
		}
		s.failures++
		wait := retryDelay(s.failures, s.opts.RetryFirst, s.opts.RetryMax)
		var busy *core.LogsBusyError
		if errors.As(err, &busy) && busy.HasWait && busy.Wait > wait {
			wait = busy.Wait
		}
		if wait > s.opts.RetryMax {
			wait = s.opts.RetryMax
		}
		s.nextSend = s.now().Add(wait)
		return false
	}

	s.failures = 0
	s.nextSend = s.now().Add(s.opts.MinGap)

	s.mu.Lock()
	defer s.mu.Unlock()
	if epoch != s.epoch {
		return true // Forget ran while the answer was on its way
	}
	n := len(payload.Lines)
	if n > len(s.pending) {
		n = len(s.pending)
	}
	for i := 0; i < n; i++ {
		p := s.pending[i]
		s.pending[i] = pendingLine{}
		s.pendingBytes -= p.Size
		s.saved[p.Source] = p.Pos
	}
	if s.pendingBytes < 0 {
		s.pendingBytes = 0
	}
	s.pending = s.pending[n:]
	if len(s.pending) == 0 {
		s.pending = nil
	}
	s.saveStateLocked()
	return true
}

func retryDelay(failures int, first, max time.Duration) time.Duration {
	if failures < 1 {
		failures = 1
	}
	d := first
	for i := 1; i < failures && d < max; i++ {
		if d > max/2 {
			d = max
			break
		}
		d *= 2
	}
	if d > max {
		d = max
	}
	return d
}
