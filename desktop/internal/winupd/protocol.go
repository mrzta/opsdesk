package winupd

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

const (
	// MaxLine is the largest JSON line either side of a worker pipe accepts.
	MaxLine = 64 << 10

	// Fixed arguments used when a program starts its own update worker. No other argument is accepted.
	WorkerArg     = "--updates-worker"
	ReadWorkerArg = "--updates-read"

	defaultTotalLimit = 4 * time.Hour
	defaultSearchTime = 30 * time.Minute
	defaultReadLimit  = 5 * time.Minute
)

var (
	errLineTooLong = errors.New("the line is too long")
	errNoResult    = errors.New("Windows Update stopped without an answer.")
)

type logFunc = func(string, ...any)

// Limits are the whole-run and search-quiet limits for an install worker.
type Limits struct {
	Total       time.Duration
	SearchQuiet time.Duration
}

var DefaultLimits = Limits{Total: defaultTotalLimit, SearchQuiet: defaultSearchTime}

// WorkerRequest is the one line sent to the service's install worker.
type WorkerRequest struct {
	IDs []string `json:"ids"`
}

// ReadRequest is the one line sent to the tray's read worker.
type ReadRequest struct {
	Asked bool `json:"asked"`
}

// ProgressLine is one progress message from an install worker.
type ProgressLine struct {
	Type  string `json:"type"` // "progress"
	State string `json:"state"`
	Done  int    `json:"done,omitempty"`
	Total int    `json:"total,omitempty"`
}

// Outcome says what happened to one chosen update.
type Outcome struct {
	ID      string `json:"id,omitempty"`
	KB      string `json:"kb,omitempty"`
	OK      bool   `json:"ok"`
	Warning bool   `json:"warning,omitempty"`
	Code    int32  `json:"code,omitempty"`
	Error   string `json:"error,omitempty"`
}

// Result is the final answer of an install run.
type Result struct {
	State   string    `json:"state"` // "done" or "failed"
	Done    int       `json:"done"`
	Total   int       `json:"total"`
	Reboot  bool      `json:"reboot,omitempty"`
	Error   string    `json:"error,omitempty"`
	Warning string    `json:"warning,omitempty"`
	Updates []Outcome `json:"updates,omitempty"`
}

// ResultLine is the final JSON line written by an install worker.
type ResultLine struct {
	Type  string `json:"type"` // "result"
	State string `json:"state"`
	Done  int    `json:"done"`
	Total int    `json:"total"`

	Reboot  bool      `json:"reboot,omitempty"`
	Error   string    `json:"error,omitempty"`
	Warning string    `json:"warning,omitempty"`
	Updates []Outcome `json:"updates,omitempty"`
}

func (r ResultLine) result() Result {
	return Result{State: r.State, Done: r.Done, Total: r.Total, Reboot: r.Reboot,
		Error: r.Error, Warning: r.Warning, Updates: r.Updates}
}

func resultLine(r Result) ResultLine {
	return ResultLine{Type: "result", State: r.State, Done: r.Done, Total: r.Total,
		Reboot: r.Reboot, Error: r.Error, Warning: r.Warning, Updates: r.Updates}
}

// fitResultLine keeps the final result line within MaxLine by trimming per-update
// detail fields, and dropping the update list only as a last resort.
func fitResultLine(r Result) ResultLine {
	rl := resultLine(r)
	if data, err := json.Marshal(rl); err == nil && len(data) <= MaxLine {
		return rl
	}
	for i := range rl.Updates {
		rl.Updates[i].Error = ""
	}
	if data, err := json.Marshal(rl); err == nil && len(data) <= MaxLine {
		return rl
	}
	for i := range rl.Updates {
		rl.Updates[i].ID = ""
		rl.Updates[i].KB = ""
	}
	if data, err := json.Marshal(rl); err == nil && len(data) <= MaxLine {
		return rl
	}
	rl.Updates = nil
	return rl
}

// ReadResultLine is the final JSON line written by the tray's read worker.
type ReadResultLine struct {
	Type    string  `json:"type"` // "result"
	Record  *Record `json:"record,omitempty"`
	Error   string  `json:"error,omitempty"`
	Code    int32   `json:"code,omitempty"`
	Skipped string  `json:"skipped,omitempty"`
}

// WorkerEngine is the part inside the service's worker process that talks to Windows Update.
type WorkerEngine interface {
	Search() ([]Item, error)
	// Download returns a warning (ResultCode 3) and an error for one update.
	Download(item Item) (warn bool, err error)
	// Install returns reboot needed, a warning (ResultCode 3) and an error for one update.
	Install(item Item) (reboot, warn bool, err error)
	Close()
}

func writeJSONLine(w io.Writer, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(data) > MaxLine {
		return errLineTooLong
	}
	data = append(data, '\n')
	_, err = w.Write(data)
	return err
}

func readLine(br *bufio.Reader) ([]byte, error) {
	var line []byte
	for {
		part, err := br.ReadSlice('\n')
		if len(line)+len(part) > MaxLine+1 {
			return nil, errLineTooLong
		}
		line = append(line, part...)
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil {
			if errors.Is(err, io.EOF) && len(line) == 0 {
				return nil, io.EOF
			}
			if errors.Is(err, io.EOF) {
				return nil, io.ErrUnexpectedEOF
			}
			return nil, err
		}
		break
	}
	if len(line) > 0 && line[len(line)-1] == '\n' {
		line = line[:len(line)-1]
	}
	if len(line) > 0 && line[len(line)-1] == '\r' {
		line = line[:len(line)-1]
	}
	if len(line) > MaxLine {
		return nil, errLineTooLong
	}
	return line, nil
}

func strictDecode(data []byte, v any) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return errors.New("the message is not a JSON object")
	}
	d := json.NewDecoder(bytes.NewReader(trimmed))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return fmt.Errorf("the message is not valid: %v", err)
	}
	var extra any
	if err := d.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("the message is not valid")
	}
	return nil
}

func newBufReader(r io.Reader) *bufio.Reader {
	return bufio.NewReaderSize(r, MaxLine+2)
}

func humanDuration(d time.Duration) string {
	if d == time.Hour {
		return "1 hour"
	}
	if d%time.Hour == 0 && d >= time.Hour {
		return fmt.Sprintf("%d hours", d/time.Hour)
	}
	if d == time.Minute {
		return "1 minute"
	}
	if d%time.Minute == 0 && d >= time.Minute {
		return fmt.Sprintf("%d minutes", d/time.Minute)
	}
	return d.String()
}

type lineMsg struct {
	data []byte
	err  error
}

func readLines(r io.Reader, out chan<- lineMsg, done <-chan struct{}) {
	br := newBufReader(r)
	for {
		data, err := readLine(br)
		select {
		case out <- lineMsg{data: data, err: err}:
		case <-done:
			return
		}
		if err != nil {
			return
		}
	}
}

func stopTimer(t *time.Timer) {
	if !t.Stop() {
		select {
		case <-t.C:
		default:
		}
	}
}

// runInstallProtocol sends the ids to an install worker and reads its progress and result lines.
func runInstallProtocol(r io.Reader, w io.WriteCloser, kill func(), ids []string,
	onProgress func(ProgressLine), logf logFunc, lim Limits) (Result, error) {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	if lim.Total <= 0 {
		lim.Total = defaultTotalLimit
	}
	if lim.SearchQuiet <= 0 {
		lim.SearchQuiet = defaultSearchTime
	}
	if err := writeJSONLine(w, WorkerRequest{IDs: ids}); err != nil {
		if kill != nil {
			kill()
		}
		_ = w.Close()
		return Result{}, err
	}
	_ = w.Close()

	lines := make(chan lineMsg, 8)
	done := make(chan struct{})
	defer close(done)
	go readLines(r, lines, done)

	totalTimer := time.NewTimer(lim.Total)
	defer totalTimer.Stop()
	searchTimer := time.NewTimer(lim.SearchQuiet)
	defer searchTimer.Stop()
	totalC := totalTimer.C
	searchC := searchTimer.C
	searching := true

	for {
		select {
		case <-totalC:
			if kill != nil {
				kill()
			}
			return Result{}, fmt.Errorf("Windows Update did not finish within %s.", humanDuration(lim.Total))
		case <-searchC:
			if !searching {
				searchC = nil
				continue
			}
			if kill != nil {
				kill()
			}
			return Result{}, fmt.Errorf("Windows Update did not answer within %s.", humanDuration(lim.SearchQuiet))
		case msg := <-lines:
			if msg.err != nil {
				if errors.Is(msg.err, errLineTooLong) {
					if kill != nil {
						kill()
					}
					return Result{}, errors.New("Windows Update sent a line that is too long.")
				}
				if kill != nil {
					kill()
				}
				if errors.Is(msg.err, io.EOF) || errors.Is(msg.err, io.ErrUnexpectedEOF) {
					return Result{}, errNoResult
				}
				return Result{}, fmt.Errorf("Windows Update sent a line that could not be read: %v", msg.err)
			}
			var head struct {
				Type string `json:"type"`
			}
			if err := json.Unmarshal(msg.data, &head); err != nil || head.Type == "" {
				if kill != nil {
					kill()
				}
				return Result{}, errors.New("Windows Update sent an unknown message.")
			}
			switch head.Type {
			case "progress":
				var p ProgressLine
				if err := strictDecode(msg.data, &p); err != nil {
					if kill != nil {
						kill()
					}
					return Result{}, fmt.Errorf("Windows Update sent an invalid progress line: %v", err)
				}
				if p.State != "searching" && p.State != "downloading" && p.State != "installing" || p.Done < 0 || p.Total < 0 {
					if kill != nil {
						kill()
					}
					return Result{}, errors.New("Windows Update sent an invalid progress line.")
				}
				if p.State == "searching" {
					if searching {
						stopTimer(searchTimer)
						searchTimer.Reset(lim.SearchQuiet)
						searchC = searchTimer.C
					}
				} else if searching {
					searching = false
					stopTimer(searchTimer)
					searchC = nil
				}
				if onProgress != nil {
					onProgress(p)
				}
			case "result":
				var rl ResultLine
				if err := strictDecode(msg.data, &rl); err != nil {
					if kill != nil {
						kill()
					}
					return Result{}, fmt.Errorf("Windows Update sent an invalid result line: %v", err)
				}
				if (rl.State != "done" && rl.State != "failed") || rl.Done < 0 || rl.Total < 0 {
					if kill != nil {
						kill()
					}
					return Result{}, errors.New("Windows Update sent an invalid result line.")
				}
				return rl.result(), nil
			default:
				if kill != nil {
					kill()
				}
				return Result{}, errors.New("Windows Update sent an unknown message.")
			}
		}
	}
}

// runReadProtocol sends asked to a read worker and waits for its one result line.
func runReadProtocol(ctx context.Context, r io.Reader, w io.WriteCloser, kill func(), asked bool,
	logf logFunc, timeout time.Duration) (Record, error) {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	if timeout <= 0 {
		timeout = defaultReadLimit
	}
	if err := writeJSONLine(w, ReadRequest{Asked: asked}); err != nil {
		if kill != nil {
			kill()
		}
		_ = w.Close()
		return Record{}, err
	}
	_ = w.Close()

	lines := make(chan lineMsg, 4)
	done := make(chan struct{})
	defer close(done)
	go readLines(r, lines, done)
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			if kill != nil {
				kill()
			}
			return Record{}, ctx.Err()
		case <-timer.C:
			if kill != nil {
				kill()
			}
			return Record{}, fmt.Errorf("Windows Update did not answer within %s.", humanDuration(timeout))
		case msg := <-lines:
			if msg.err != nil {
				if errors.Is(msg.err, errLineTooLong) {
					if kill != nil {
						kill()
					}
					return Record{}, errors.New("Windows Update sent a line that is too long.")
				}
				if kill != nil {
					kill()
				}
				if errors.Is(msg.err, io.EOF) || errors.Is(msg.err, io.ErrUnexpectedEOF) {
					return Record{}, errNoResult
				}
				return Record{}, fmt.Errorf("Windows Update sent a line that could not be read: %v", msg.err)
			}
			var head struct {
				Type string `json:"type"`
			}
			if err := json.Unmarshal(msg.data, &head); err != nil || head.Type != "result" {
				if kill != nil {
					kill()
				}
				return Record{}, errors.New("Windows Update sent an unknown message.")
			}
			var rr ReadResultLine
			if err := strictDecode(msg.data, &rr); err != nil {
				if kill != nil {
					kill()
				}
				return Record{}, fmt.Errorf("Windows Update sent an invalid result line: %v", err)
			}
			if rr.Skipped != "" {
				return Record{}, &Skipped{Reason: rr.Skipped}
			}
			if rr.Error != "" {
				if rr.Code != 0 {
					return Record{}, &CodeError{Code: rr.Code}
				}
				return Record{}, errors.New(CleanText(rr.Error))
			}
			if rr.Record == nil {
				return Record{}, errors.New("Windows Update sent an empty answer.")
			}
			return Normalize(*rr.Record), nil
		}
	}
}

// serveInstall is the install worker side: one request line in, progress lines then one result out.
func serveInstall(in io.Reader, out io.Writer, engine WorkerEngine, logf logFunc) error {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	br := newBufReader(in)
	data, err := readLine(br)
	if err != nil {
		logf("updates worker: request line refused: %v", err)
		return err
	}
	var req WorkerRequest
	if err := strictDecode(data, &req); err != nil {
		logf("updates worker: request refused: %v", err)
		return err
	}
	ids, err := CleanIDs(req.IDs)
	if err != nil {
		logf("updates worker: ids refused: %s", err)
		return err
	}
	defer engine.Close()
	var outErr error
	emit := func(p ProgressLine) {
		if outErr != nil {
			return
		}
		p.Type = "progress"
		outErr = writeJSONLine(out, p)
	}
	res := runInstall(ids, engine, emit, logf)
	if outErr != nil {
		return outErr
	}
	if err := writeJSONLine(out, fitResultLine(res)); err != nil {
		return err
	}
	return nil
}

func updateLabel(item Item) string {
	if kb := strings.TrimSpace(item.KB); kb != "" {
		return CleanText(kb)
	}
	if title := strings.TrimSpace(item.Title); title != "" {
		return CleanText(title)
	}
	return CleanText(item.ID)
}

func logLabel(item Item, index int) string {
	if kb := strings.TrimSpace(item.KB); kb != "" {
		return CleanText(kb)
	}
	if id := strings.TrimSpace(item.ID); id != "" {
		return CleanText(id)
	}
	return fmt.Sprintf("update %d", index+1)
}

func codeOf(err error) int32 {
	var ce *CodeError
	if errors.As(err, &ce) {
		return ce.Code
	}
	return 0
}

// runInstall searches again, selects only named waiting updates, and downloads and installs
// each chosen update on its own so one failure does not stop the rest.
func runInstall(ids []string, engine WorkerEngine, emit func(ProgressLine), logf logFunc) Result {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	progress := func(state string, done, total int) {
		if emit != nil {
			emit(ProgressLine{State: state, Done: done, Total: total})
		}
	}
	progress("searching", 0, 0)
	logf("updates worker: searching for %d chosen id(s)", len(ids))
	items, err := engine.Search()
	if err != nil {
		msg := PlainError(err)
		logf("updates worker: search failed: %s", msg)
		return Result{State: "failed", Error: msg}
	}
	logf("updates worker: search returned %d waiting update(s)", len(items))
	chosen := Select(items, ids)
	if len(chosen) == 0 {
		msg := "None of the chosen updates are waiting any more."
		logf("updates worker: failed: %s", msg)
		return Result{State: "failed", Error: msg}
	}
	total := len(chosen)
	logf("updates worker: installing %d of %d chosen", total, len(ids))
	outcomes := make([]Outcome, total)
	downloaded := make([]bool, total)
	var failed, warnings []string
	var rebootAny bool

	progress("downloading", 0, total)
	for i, item := range chosen {
		outcomes[i] = Outcome{ID: item.ID, KB: item.KB}
		warn, derr := engine.Download(item)
		if derr != nil {
			code := codeOf(derr)
			msg := PlainError(derr)
			outcomes[i].Code = code
			outcomes[i].Error = msg
			failed = append(failed, fmt.Sprintf("%s failed: %s", updateLabel(item), msg))
			logf("updates worker: download %s result=%s error=0x%08X %s", logLabel(item, i), "failed", uint32(code), msg)
			progress("downloading", i+1, total)
			continue
		}
		downloaded[i] = true
		if warn {
			outcomes[i].Warning = true
		}
		logf("updates worker: download %s result=%s warning=%v", logLabel(item, i), "ok", warn)
		progress("downloading", i+1, total)
	}

	progress("installing", 0, total)
	installed := 0
	for i, item := range chosen {
		if !downloaded[i] {
			progress("installing", i+1, total)
			continue
		}
		reboot, warn, ierr := engine.Install(item)
		if ierr != nil {
			code := codeOf(ierr)
			msg := PlainError(ierr)
			outcomes[i].OK = false
			outcomes[i].Warning = false
			outcomes[i].Code = code
			outcomes[i].Error = msg
			failed = append(failed, fmt.Sprintf("%s failed: %s", updateLabel(item), msg))
			logf("updates worker: install %s result=%s error=0x%08X %s", logLabel(item, i), "failed", uint32(code), msg)
			progress("installing", i+1, total)
			continue
		}
		installed++
		outcomes[i].OK = true
		if warn {
			outcomes[i].Warning = true
		}
		if outcomes[i].Warning {
			warnings = append(warnings, updateLabel(item))
		}
		if reboot {
			rebootAny = true
		}
		logf("updates worker: install %s result=%s warning=%v reboot=%v", logLabel(item, i), "ok", warn, reboot)
		progress("installing", i+1, total)
	}

	res := Result{State: "done", Done: installed, Total: total, Reboot: rebootAny, Updates: outcomes}
	if len(warnings) > 0 {
		res.Warning = CleanText(fmt.Sprintf("%d of %d installed; %s succeeded with errors", installed, total, strings.Join(warnings, ", ")))
		logf("updates worker: finished with warning: %s", res.Warning)
	}
	if len(failed) > 0 {
		res.State = "failed"
		res.Error = CleanText(fmt.Sprintf("%d of %d installed; %s", installed, total, strings.Join(failed, "; ")))
		logf("updates worker: failed: %s", res.Error)
		return res
	}
	if len(warnings) == 0 {
		logf("updates worker: finished %d update(s), restart needed: %v", total, rebootAny)
	}
	return res
}
