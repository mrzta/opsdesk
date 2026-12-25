package winupd

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"
)

func TestRecordLimits(t *testing.T) {
	rec := Record{}
	for i := 0; i < 150; i++ {
		rec.Waiting = append(rec.Waiting, Waiting{
			ID: string(rune('a'+i%26)) + "-id", Title: strings.Repeat("T", 250) + "\x00\x1b",
			KB: "KB1", Kind: "bogus", Size: -5, Since: -2,
		})
	}
	for i := 0; i < 60; i++ {
		rec.Recent = append(rec.Recent, Recent{Title: strings.Repeat("R", 250), KB: "KB2", At: -1, Code: "0\x00"})
	}
	rec.ActiveHours = []int{25, 4}
	rec.Install = &Progress{State: "weird", Error: strings.Repeat("E", 300) + "\x00", Done: -2, Total: -1}
	out := Normalize(rec)
	if len(out.Waiting) != MaxWaiting || len(out.Recent) != MaxRecent {
		t.Fatalf("limits: %d waiting, %d recent", len(out.Waiting), len(out.Recent))
	}
	if len(out.Waiting[0].Title) != TextMax || len(out.Recent[0].Title) != TextMax || strings.ContainsRune(out.Waiting[0].Title, 0) {
		t.Fatalf("text not cleaned: %q", out.Waiting[0].Title)
	}
	if out.Waiting[0].Kind != "other" || out.Waiting[0].Size != 0 || out.Waiting[0].Since != 0 {
		t.Fatalf("waiting not bounded: %+v", out.Waiting[0])
	}
	if out.ActiveHours != nil || out.Install == nil || out.Install.State != "idle" || len(out.Install.Error) != TextMax {
		t.Fatalf("other fields: %+v %+v", out.ActiveHours, out.Install)
	}
}

type fakeBackend struct {
	mu        sync.Mutex
	waiting   []Item
	download  []string
	installed []string
	block     chan struct{}
	started   chan struct{}
	fail      error
}

func (f *fakeBackend) Search() ([]Item, error) { return f.waiting, nil }
func (f *fakeBackend) Download(items []Item, progress func(int, int)) error {
	for i, it := range items {
		progress(i+1, len(items))
		f.mu.Lock()
		f.download = append(f.download, it.ID)
		f.mu.Unlock()
	}
	if f.block != nil {
		if f.started != nil {
			select {
			case f.started <- struct{}{}:
			default:
			}
		}
		<-f.block
	}
	return f.fail
}
func (f *fakeBackend) Install(items []Item, progress func(int, int)) (InstallResult, error) {
	for i, it := range items {
		progress(i+1, len(items))
		f.mu.Lock()
		f.installed = append(f.installed, it.ID)
		f.mu.Unlock()
	}
	return InstallResult{Reboot: len(items) > 0}, nil
}
func (f *fakeBackend) Close() {}

func waitDone(t *testing.T, m *Manager) *Progress {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if p := m.Status(); p != nil && (p.State == "done" || p.State == "failed") {
			return p
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("run did not finish")
	return nil
}

func TestSelectAndManagerRules(t *testing.T) {
	waiting := []Item{
		{ID: "sec", Kind: "security"},
		{ID: "drv", Kind: "driver"},
		{ID: "feat", Kind: "feature"},
	}
	// Only waiting ids that were named; a driver/feature needs to be named itself.
	if got := Select(waiting, []string{"sec", "missing"}); len(got) != 1 || got[0].ID != "sec" {
		t.Fatalf("selected wrong: %+v", got)
	}
	if got := Select(waiting, []string{"drv"}); len(got) != 1 || got[0].ID != "drv" {
		t.Fatalf("named driver not selected: %+v", got)
	}
	if got := Select(waiting, []string{"missing"}); len(got) != 0 {
		t.Fatalf("selected a non-waiting id: %+v", got)
	}

	b := &fakeBackend{waiting: waiting}
	m := NewManager(b, nil)
	if err := m.Start([]string{"missing"}); err != nil {
		t.Fatal(err)
	}
	if p := waitDone(t, m); p.State != "failed" || !strings.Contains(p.Error, "waiting") {
		t.Fatalf("non-waiting id: %+v", p)
	}
	if len(b.installed) != 0 {
		t.Fatalf("installed a non-waiting update: %v", b.installed)
	}

	// An id that is not waiting is ignored; a driver not named is never installed.
	if err := m.Start([]string{"sec", "missing"}); err != nil {
		t.Fatal(err)
	}
	if p := waitDone(t, m); p.State != "done" || p.Total != 1 || !p.Reboot {
		t.Fatalf("done progress: %+v", p)
	}
	if len(b.download) != 1 || b.download[0] != "sec" || len(b.installed) != 1 || b.installed[0] != "sec" {
		t.Fatalf("driver was installed or security missed: %v %v", b.download, b.installed)
	}

	// One run at a time.
	b2 := &fakeBackend{waiting: waiting, block: make(chan struct{}), started: make(chan struct{}, 1)}
	m2 := NewManager(b2, nil)
	if err := m2.Start([]string{"sec"}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-b2.started:
	case <-time.After(time.Second):
		t.Fatal("first run did not start")
	}
	if err := m2.Start([]string{"drv"}); err == nil || !strings.Contains(err.Error(), "already") {
		t.Fatalf("second run accepted: %v", err)
	}
	close(b2.block)
	if p := waitDone(t, m2); p.State != "done" {
		t.Fatalf("first run: %+v", p)
	}
	if err := m2.Start(nil); err == nil {
		t.Fatal("empty ids accepted")
	}
	var ce *CodeError
	if got := PlainError(&CodeError{Code: -2147467259}); !strings.Contains(got, "0x80004005") || errors.As(errors.New(got), &ce) {
		t.Fatalf("plain error: %q", got)
	}
}

type fakeEngine struct {
	items        []Item
	downloadErr  map[string]error
	installErr   map[string]error
	downloadWarn map[string]bool
	installWarn  map[string]bool
	reboot       bool
	closed       bool
}

func (f *fakeEngine) Search() ([]Item, error) { return f.items, nil }
func (f *fakeEngine) Download(item Item) (bool, error) {
	return f.downloadWarn[item.ID], f.downloadErr[item.ID]
}
func (f *fakeEngine) Install(item Item) (bool, bool, error) {
	return f.reboot, f.installWarn[item.ID], f.installErr[item.ID]
}
func (f *fakeEngine) Close() { f.closed = true }

type fakeRunnerBackend struct {
	fakeBackend
	res   Result
	err   error
	start chan struct{}
	block chan struct{}
}

func (f *fakeRunnerBackend) Run(ids []string, onProgress func(ProgressLine)) (Result, error) {
	if onProgress != nil {
		onProgress(ProgressLine{State: "searching"})
	}
	if f.block != nil {
		if f.start != nil {
			select {
			case f.start <- struct{}{}:
			default:
			}
		}
		<-f.block
	}
	return f.res, f.err
}
func (f *fakeRunnerBackend) Close() {}

func TestVariantSizeAndTypes(t *testing.T) {
	if unsafe.Sizeof(variant{}) != 24 {
		t.Fatalf("VARIANT is %d bytes, have 24", unsafe.Sizeof(variant{}))
	}
	v := variant{VT: vtI4}
	*(*int32)(unsafe.Pointer(&v.Val)) = -7
	if n, err := v.intValue(); err != nil || n != -7 {
		t.Fatalf("I4: %d %v", n, err)
	}
	if b, err := (&variant{VT: vtBool}).boolValue(); err != nil || b {
		t.Fatalf("BOOL false: %v %v", b, err)
	}
	if got, err := (&variant{VT: vtEmpty}).stringValue(); err != nil || got != "" {
		t.Fatalf("EMPTY: %q %v", got, err)
	}
	if got, err := (&variant{VT: vtNull}).dateValue(); err != nil || got != 0 {
		t.Fatalf("NULL date: %v %v", got, err)
	}
	d := variant{VT: vtDecimal}
	raw := variantData(&d)
	raw[2] = 2 // scale
	binary.LittleEndian.PutUint64(raw[8:16], 12345)
	if n, err := d.decimalValue(); err != nil || n != 123 {
		t.Fatalf("DECIMAL: %d %v", n, err)
	}
	if _, err := (&variant{VT: 99}).intValue(); err == nil || !strings.Contains(err.Error(), "VARIANT type 99") {
		t.Fatalf("unknown type guessed: %v", err)
	}
}

func TestWorkerLineProtocol(t *testing.T) {
	items := []Item{{ID: "a", KB: "KB111", Title: "A"}, {ID: "b", KB: "KB222", Title: "B"}}
	eng := &fakeEngine{items: items}
	reqR, reqW := io.Pipe()
	outR, outW := io.Pipe()
	worker := make(chan error, 1)
	go func() {
		err := serveInstall(reqR, outW, eng, nil)
		_ = outW.Close()
		worker <- err
	}()
	var states []string
	res, err := runInstallProtocol(outR, reqW, func() {
		_ = outR.Close()
		_ = outW.Close()
	}, []string{"a"}, func(p ProgressLine) { states = append(states, p.State) }, nil, Limits{Total: time.Minute, SearchQuiet: time.Minute})
	if err != nil || res.State != "done" || res.Done != 1 || res.Total != 1 || len(res.Updates) != 1 || !res.Updates[0].OK {
		t.Fatalf("protocol: %+v %v", res, err)
	}
	if err := <-worker; err != nil {
		t.Fatal(err)
	}
	if !eng.closed || len(states) < 3 || states[0] != "searching" {
		t.Fatalf("progress/close: %v %v", states, eng.closed)
	}

	// Unknown fields and too-long lines are refused on both directions.
	if err := serveInstall(strings.NewReader(`{"ids":["a"],"extra":1}`+"\n"), &bytes.Buffer{}, &fakeEngine{}, nil); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("unknown field accepted: %v", err)
	}
	if err := serveInstall(strings.NewReader(strings.Repeat("x", MaxLine+1)+"\n"), &bytes.Buffer{}, &fakeEngine{}, nil); !errors.Is(err, errLineTooLong) {
		t.Fatalf("long input line: %v", err)
	}
	if err := writeJSONLine(&bytes.Buffer{}, strings.Repeat("x", MaxLine+1)); !errors.Is(err, errLineTooLong) {
		t.Fatalf("long output line: %v", err)
	}
	outR2, outW2 := io.Pipe()
	go func() { _, _ = outW2.Write([]byte(strings.Repeat("x", MaxLine+1) + "\n")) }()
	var reqBuf bufWriteCloser
	_, err = runInstallProtocol(outR2, &reqBuf, func() { _ = outR2.Close(); _ = outW2.Close() }, []string{"a"}, nil, nil, Limits{Total: time.Minute, SearchQuiet: time.Minute})
	if err == nil || !strings.Contains(err.Error(), "too long") {
		t.Fatalf("long worker line: %v", err)
	}
}

type bufWriteCloser struct{ bytes.Buffer }

func (b *bufWriteCloser) Close() error { return nil }

func TestWorkerChildEndsAndTimeLimits(t *testing.T) {
	// A child that ends without a result becomes a failed run with plain words.
	outR, outW := io.Pipe()
	_ = outW.Close()
	var reqBuf bufWriteCloser
	_, err := runInstallProtocol(outR, &reqBuf, nil, []string{"a"}, nil, nil, Limits{Total: time.Minute, SearchQuiet: time.Minute})
	if err == nil || !strings.Contains(err.Error(), "stopped without an answer") {
		t.Fatalf("child ended early: %v", err)
	}
	m := NewManager(&fakeRunnerBackend{err: err}, nil)
	if e := m.Start([]string{"a"}); e != nil {
		t.Fatal(e)
	}
	if p := waitDone(t, m); p.State != "failed" || !strings.Contains(p.Error, "stopped without an answer") || p.Done != 0 {
		t.Fatalf("failed progress: %+v", p)
	}

	// 30 minutes without a progress line while searching, or four hours in total.
	outR, outW = io.Pipe()
	kill := func() { _ = outR.Close(); _ = outW.Close() }
	var reqBuf2 bufWriteCloser
	start := time.Now()
	_, err = runInstallProtocol(outR, &reqBuf2, kill, []string{"a"}, nil, nil, Limits{Total: time.Minute, SearchQuiet: 30 * time.Millisecond})
	if err == nil || !strings.Contains(err.Error(), "did not answer") || time.Since(start) > 2*time.Second {
		t.Fatalf("search time limit: %v", err)
	}
	outR, outW = io.Pipe()
	go func() {
		_, _ = outW.Write([]byte(`{"type":"progress","state":"searching"}` + "\n"))
		time.Sleep(time.Second)
		_ = outW.Close()
	}()
	var reqBuf3 bufWriteCloser
	_, err = runInstallProtocol(outR, &reqBuf3, func() { _ = outR.Close(); _ = outW.Close() }, []string{"a"}, nil, nil, Limits{Total: 60 * time.Millisecond, SearchQuiet: time.Hour})
	if err == nil || !strings.Contains(err.Error(), "did not finish") {
		t.Fatalf("whole-run time limit: %v", err)
	}
}

func TestPartlyFailedAndWarningRuns(t *testing.T) {
	items := []Item{{ID: "a", KB: "KB111"}, {ID: "b", KB: "KB222"}, {ID: "c", KB: "KB333"}}
	eng := &fakeEngine{items: items, installErr: map[string]error{"b": &CodeError{Code: -2147467259}}}
	res := runInstall([]string{"a", "b", "c"}, eng, nil, nil)
	if res.State != "failed" || res.Done != 2 || res.Total != 3 ||
		!strings.Contains(res.Error, "2 of 3 installed") || !strings.Contains(res.Error, "KB222 failed") {
		t.Fatalf("partial failure: %+v", res)
	}
	if len(res.Updates) != 3 || !res.Updates[0].OK || res.Updates[1].OK || !res.Updates[2].OK {
		t.Fatalf("per update outcomes: %+v", res.Updates)
	}
	// ResultCode 3 is done with a warning, not failed.
	eng2 := &fakeEngine{items: items, installWarn: map[string]bool{"c": true}, reboot: true}
	res = runInstall([]string{"a", "b", "c"}, eng2, nil, nil)
	if res.State != "done" || res.Done != 3 || res.Total != 3 || !res.Reboot ||
		!strings.Contains(res.Warning, "KB333") || !res.Updates[2].Warning {
		t.Fatalf("warning run: %+v", res)
	}
	// Manager keeps done with its warning and partial failure per update.
	runner := &fakeRunnerBackend{res: Result{State: "done", Done: 3, Total: 3, Reboot: true, Warning: "3 of 3 installed; KB333 succeeded with errors"}}
	m := NewManager(runner, nil)
	if err := m.Start([]string{"a"}); err != nil {
		t.Fatal(err)
	}
	if p := waitDone(t, m); p.State != "done" || p.Warning == "" || !p.Reboot {
		t.Fatalf("manager warning: %+v", p)
	}
	runner2 := &fakeRunnerBackend{res: Result{State: "failed", Done: 2, Total: 3, Error: "2 of 3 installed; KB222 failed: x"}}
	m2 := NewManager(runner2, nil)
	if err := m2.Start([]string{"a", "b", "c"}); err != nil {
		t.Fatal(err)
	}
	if p := waitDone(t, m2); p.State != "failed" || p.Done != 2 || !strings.Contains(p.Error, "2 of 3 installed") {
		t.Fatalf("manager partial: %+v", p)
	}
}
