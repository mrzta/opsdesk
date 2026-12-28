package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"wintray/brand"
	"wintray/internal/core"
	"wintray/internal/safe"
	"wintray/internal/winupd"
)

const (
	maxJobs       = 4
	maxTerminals  = 2
	maxEventBytes = 256 << 10
	maxResult     = 4 << 20
	pieceSize     = 1 << 20
	maxInput      = 64 << 10
	seenIDs       = 4096
)

func answered(status int) error {
	return fmt.Errorf("%s answered with HTTP %d.", brand.This.Name, status)
}

// Variables so tests can shorten them.
var (
	deadAfter    = 45 * time.Second
	metricsFirst = 2 * time.Second
	metricsEvery = time.Minute
	stableAfter  = 30 * time.Second
	drainWait    = 5 * time.Second
	backoff      = core.Backoff
)

var jobID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// State is what the tray shows.
type State struct {
	Connected bool
	Why       string // why not connected
	Terminals int
	Changing  int   // file changes running
	Jobs      int   // all jobs running, terminals too
	PowerAt   int64 // unix time of a restart/shutdown asked from the server, 0: none
	PowerOff  bool  // PowerAt is a shutdown, not a restart
}

// VPN is the protection the app's VPN has in place.
type VPN struct {
	DNS  bool `json:"dns"`  // DNS leak protection
	Kill bool `json:"kill"` // kill switch
}

// Agent runs the jobs of one server. Run it once at a time.
type Agent struct {
	Client   *core.Client
	Sys      System
	Log      *Log
	OnChange func(State) // called from any goroutine; must not block

	// VPN is what the app's own VPN has in place, for this PC's page. nil: it is not used.
	VPN atomic.Pointer[VPN]

	// Updates reads Windows Update and asks the VPN service to install chosen updates.
	Updates UpdateSource

	mu      sync.Mutex
	state   State
	running int
	seen    map[string]bool
	order   []string
	held    bool // an update is being installed: take no jobs
	// power restart/shutdown notice from the server, so the tray can offer Cancel.
	PowerAt int64
	// Windows update bookkeeping
	scanMu        sync.Mutex
	recordMu      sync.Mutex
	lastRecord    winupd.Record
	haveRecord    bool
	lastStatusSig string
	scans         int // records read so far, under recordMu
	refusals      atomic.Int32
}

// Hold stops new jobs from starting, but only when none is running.
func (a *Agent) Hold() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.held = a.running == 0
	return a.held
}

// Release takes jobs again.
func (a *Agent) Release() {
	a.mu.Lock()
	a.held = false
	a.mu.Unlock()
}

// CancelPower cancels a restart/shutdown asked from the server and clears its notice.
func (a *Agent) CancelPower() error {
	err := a.Sys.CancelPower()
	if err == nil {
		a.change(func(s *State) { s.PowerAt = 0 })
	}
	return err
}

func (a *Agent) change(f func(*State)) {
	a.mu.Lock()
	f(&a.state)
	s := a.state
	a.mu.Unlock()
	if a.OnChange != nil {
		a.OnChange(s)
	}
}

type job struct {
	ID      string          `json:"id"`
	Op      string          `json:"op"`
	Input   json.RawMessage `json:"input"`
	Timeout int             `json:"timeout"`

	cancel context.CancelFunc
	events chan termEvent // terminals only
}

type termEvent struct {
	data       []byte
	cols, rows int
}

// firstUse records an id and reports whether it was new: nothing is ever run twice.
func (a *Agent) firstUse(id string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.seen == nil {
		a.seen = map[string]bool{}
	}
	if a.seen[id] {
		return false
	}
	a.seen[id] = true
	a.order = append(a.order, id)
	if len(a.order) > seenIDs {
		delete(a.seen, a.order[0])
		a.order = a.order[1:]
	}
	return true
}

// Run follows the agent stream until ctx ends or the token is refused. When it returns,
// every job has been cancelled and every terminal killed.
func (a *Agent) Run(ctx context.Context) error {
	a.Log.Printf("managing started")
	a.startUpdates(ctx)
	defer func() {
		a.change(func(s *State) { s.Connected, s.Why = false, "" })
		a.Log.Printf("managing stopped")
	}()
	failures := 0
	for {
		started := time.Now()
		connected, wait, err := a.session(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		why := brand.This.Name + " closed the connection."
		if err != nil {
			why = err.Error()
		}
		a.change(func(s *State) { s.Connected, s.Why = false, why })
		a.Log.Printf("disconnected: %s", why)
		if errors.Is(err, core.ErrRefused) {
			return err
		}
		// Only a connection that lasted resets the wait, so two copies replacing
		// each other's stream cannot spin.
		if connected && time.Since(started) > stableAfter {
			failures = 0
		}
		failures++
		if wait <= 0 {
			wait = backoff(failures)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
}

// link is one stream and the jobs that arrived on it.
type link struct {
	ctx  context.Context
	wg   sync.WaitGroup
	mu   sync.Mutex
	jobs map[string]*job
}

// session is one stream. Its jobs end with it.
func (a *Agent) session(ctx context.Context) (connected bool, wait time.Duration, err error) {
	sctx, cancel := context.WithCancel(ctx)
	l := &link{ctx: sctx, jobs: map[string]*job{}}
	defer func() {
		cancel()
		done := make(chan struct{})
		go func() { l.wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(drainWait): // a Windows dialog can hold a delete
		}
	}()

	resp, err := a.Client.AgentRequest(sctx, http.MethodGet, "/api/agent/stream", "", nil)
	if err != nil {
		return false, 0, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized:
		return false, 0, core.ErrRefused
	case http.StatusForbidden:
		return false, 0, errors.New(brand.This.Name + " does not allow this token to manage this PC.")
	default:
		wait, _ = core.RetryAfter(resp.Header.Get("Retry-After"))
		return false, min(wait, 5*time.Minute), answered(resp.StatusCode)
	}
	a.change(func(s *State) { s.Connected, s.Why = true, "" })
	a.Log.Printf("connected")

	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	var silent atomic.Bool
	l.wg.Add(2)
	go func() { // wall clock, so a PC that slept notices at once
		defer l.wg.Done()
		defer safe.Recover(a.Log.Printf, "stream watchdog")
		t := time.NewTicker(min(time.Second, max(deadAfter/4, 10*time.Millisecond)))
		defer t.Stop()
		for {
			select {
			case <-sctx.Done():
				return
			case <-t.C:
				if time.Now().UnixNano()-last.Load() >= int64(deadAfter) {
					silent.Store(true)
					cancel()
					return
				}
			}
		}
	}()
	go func() {
		defer l.wg.Done()
		safe.Loop(a.Log.Printf, "metrics", sctx.Done(), func() { a.metrics(sctx) })
	}()

	br := bufio.NewReaderSize(resp.Body, 32<<10)
	event, data := "", []byte(nil)
	for {
		line, err := core.ReadSSELine(br, maxEventBytes)
		if err != nil {
			switch {
			case silent.Load():
				return true, 0, errors.New(brand.This.Name + " sent nothing for too long.")
			case errors.Is(err, io.EOF):
				return true, 0, nil
			}
			return true, 0, errors.New("The connection to " + brand.This.Name + " was lost.")
		}
		if line != "" {
			field, value, _ := strings.Cut(line, ":")
			value = strings.TrimPrefix(value, " ")
			switch field {
			case "event":
				event = value
			case "data":
				if len(data)+len(value)+1 > maxEventBytes {
					return true, 0, errors.New(brand.This.Name + " sent an event that is too large.")
				}
				if len(data) > 0 {
					data = append(data, '\n')
				}
				data = append(data, value...)
			}
			continue
		}
		last.Store(time.Now().UnixNano())
		// What the server sends must never end the app: a fault drops this one event.
		safe.Do(a.Log.Printf, "event", func() { a.event(l, event, data) })
		event, data = "", data[:0]
	}
}

func (a *Agent) event(l *link, event string, data []byte) {
	switch event {
	case "job":
		j := &job{}
		switch {
		case json.Unmarshal(data, j) != nil || !jobID.MatchString(j.ID):
			a.Log.Printf("ignored a job that could not be read")
		case !a.firstUse(j.ID):
			a.Log.Printf("[warn] ignored a repeated job %.8s", j.ID)
		default:
			a.start(l, j)
		}
	case "input", "resize", "cancel":
		var ev struct {
			ID   string `json:"id"`
			Data string `json:"data"`
			Cols int    `json:"cols"`
			Rows int    `json:"rows"`
		}
		if json.Unmarshal(data, &ev) != nil {
			return
		}
		l.mu.Lock()
		j := l.jobs[ev.ID]
		l.mu.Unlock()
		switch {
		case j == nil: // not started, or over
		case event == "cancel":
			j.cancel()
		case j.events != nil:
			te := termEvent{cols: ev.Cols, rows: ev.Rows}
			if event == "input" {
				raw, err := base64.StdEncoding.DecodeString(ev.Data)
				if err != nil || len(raw) == 0 || len(raw) > maxInput {
					return
				}
				te = termEvent{data: raw}
			}
			select {
			case j.events <- te:
			default:
				a.Log.Printf("[warn] job %.8s: input arrived faster than the terminal takes it", j.ID)
				j.cancel()
			}
		}
	}
}

type operation struct {
	run     func(*Agent, context.Context, *job) (any, string, error)
	timeout int // seconds when the server gives none
	longest int
	changes bool // changes files
}

// ops lists every job this PC knows. Anything else is refused.
var ops = map[string]operation{
	"hello":           {(*Agent).hello, 30, 60, false},
	"files.list":      {(*Agent).list, 60, 300, false},
	"files.stat":      {(*Agent).stat, 30, 60, false},
	"files.read":      {(*Agent).read, 600, 3600, false},
	"files.write":     {(*Agent).write, 600, 3600, true},
	"files.mkdir":     {(*Agent).mkdir, 30, 60, true},
	"files.rename":    {(*Agent).rename, 60, 300, true},
	"files.delete":    {(*Agent).remove, 300, 900, true},
	"term.open":       {(*Agent).terminal, 8 * 3600, 8 * 3600, false},
	"power.restart":   {(*Agent).power, 30, 60, false},
	"power.shutdown":  {(*Agent).power, 30, 60, false},
	"power.cancel":    {(*Agent).power, 30, 60, false},
	"lock":            {(*Agent).lock, 30, 60, false},
	"updates.check":   {(*Agent).updatesCheck, 300, 310, false},
	"updates.install": {(*Agent).updatesInstall, 30, 60, false},
}

func (a *Agent) start(l *link, j *job) {
	op, known := ops[j.Op]
	term := j.Op == "term.open"
	refuse := ""
	a.mu.Lock()
	switch {
	case !known:
		refuse = "This PC does not know how to do that."
	case a.held:
		refuse = "This PC is updating the app. Try again in a minute."
	case a.running >= maxJobs:
		refuse = "This PC is busy with other jobs. Try again shortly."
	case term && a.state.Terminals >= maxTerminals:
		refuse = "Two terminals are already open on this PC."
	default:
		a.running++
		a.state.Jobs = a.running
		if term {
			a.state.Terminals++
		}
		if op.changes {
			a.state.Changing++
		}
	}
	a.mu.Unlock()
	if refuse != "" {
		a.Log.Printf("refused %.40q %.8s: %s", j.Op, j.ID, refuse)
		if a.refusals.Add(1) > maxJobs { // a flood of refusals is dropped
			a.refusals.Add(-1)
			return
		}
		l.wg.Add(1)
		go func() {
			defer l.wg.Done()
			defer a.refusals.Add(-1)
			defer safe.Recover(a.Log.Printf, "refusal")
			a.result(l.ctx, j.ID, nil, errors.New(refuse))
		}()
		return
	}
	seconds := op.timeout
	if j.Timeout > 0 {
		seconds = min(j.Timeout, op.longest)
	}
	ctx, cancel := context.WithTimeout(l.ctx, time.Duration(seconds)*time.Second)
	j.cancel = cancel
	if term {
		j.events = make(chan termEvent, 256)
	}
	l.mu.Lock()
	l.jobs[j.ID] = j
	l.mu.Unlock()
	a.change(func(*State) {})
	l.wg.Add(1)
	go func() {
		defer l.wg.Done()
		defer cancel()
		var res any
		var detail string
		err := ctx.Err()
		if err == nil {
			// A fault in a job becomes its error: the counts below and the answer still happen.
			err = safe.Call(a.Log.Printf, j.Op, func() (e error) {
				res, detail, e = op.run(a, ctx, j)
				return e
			})
		}
		// Work that finished stays finished, even if the time ran out just after.
		if err != nil {
			switch {
			case errors.Is(ctx.Err(), context.DeadlineExceeded):
				err = errors.New("That took too long and was stopped.")
			case ctx.Err() != nil:
				err = errors.New("Cancelled.")
			}
		}
		outcome, tag := "ok", "[info] "
		if err != nil {
			outcome, tag = err.Error(), "[error] "
		}
		a.Log.Printf(tag+"%s %.8s %s: %s", j.Op, j.ID, detail, outcome)
		l.mu.Lock()
		delete(l.jobs, j.ID)
		l.mu.Unlock()
		a.change(func(s *State) {
			a.running--
			s.Jobs = a.running
			if term {
				s.Terminals--
			}
			if op.changes {
				s.Changing--
			}
		})
		a.result(l.ctx, j.ID, res, err)
	}()
}

// result tells the server how a job went. Nothing is sent once the stream is gone.
func (a *Agent) result(ctx context.Context, id string, res any, err error) {
	if ctx.Err() != nil {
		return
	}
	body := map[string]any{"ok": true, "result": res}
	if err != nil {
		body = map[string]any{"ok": false, "error": err.Error()}
	}
	raw, merr := json.Marshal(body)
	if merr != nil || len(raw) > maxResult {
		raw = []byte(`{"ok":false,"error":"The answer is too large to send."}`)
	}
	if err := a.post(ctx, "/api/agent/result/"+id, "application/json", raw); err != nil {
		a.Log.Printf("job %.8s: the result was not accepted: %s", id, err)
	}
}

func (a *Agent) post(ctx context.Context, path, contentType string, body []byte) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	if a.Client == nil {
		return errors.New("not connected to the server yet")
	}
	resp, err := a.Client.AgentRequest(ctx, http.MethodPost, path, contentType, bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode/100 != 2 {
		return answered(resp.StatusCode)
	}
	return nil
}

func (a *Agent) metrics(ctx context.Context) {
	wait := metricsFirst
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = metricsEvery
		if m := a.Sys.Metrics(); m != nil {
			if v := a.VPN.Load(); v != nil {
				m["vpn"] = v
			}
			if raw, err := json.Marshal(m); err == nil && len(raw) <= maxResult {
				if err := a.post(ctx, "/api/agent/metrics", "application/json", raw); err != nil && ctx.Err() == nil {
					a.Log.Printf("metrics not accepted: %s", err)
				}
			}
		}
	}
}

func input[T any](j *job) (T, error) {
	var v T
	if len(j.Input) > 0 && json.Unmarshal(j.Input, &v) != nil {
		return v, errors.New("The request could not be read.")
	}
	return v, nil
}

func (a *Agent) hello(context.Context, *job) (any, string, error) {
	m := a.Sys.Hello()
	m["app_version"] = core.Version
	return m, "", nil
}

func (a *Agent) power(_ context.Context, j *job) (any, string, error) {
	if j.Op == "power.cancel" {
		return map[string]any{}, "", a.CancelPower()
	}
	in, err := input[struct {
		Delay int `json:"delay"`
	}](j)
	if err != nil {
		return nil, "", err
	}
	if in.Delay <= 0 {
		in.Delay = 60
	}
	// Never at once: the person at the PC gets a notice and time to save.
	in.Delay = min(max(in.Delay, 30), 86400)
	if err := a.Sys.Power(j.Op == "power.restart", in.Delay); err != nil {
		return nil, "", err
	}
	at := time.Now().Add(time.Duration(in.Delay) * time.Second).Unix()
	a.change(func(s *State) { s.PowerAt, s.PowerOff = at, j.Op == "power.shutdown" })
	return map[string]any{"delay": in.Delay}, fmt.Sprintf("in %ds", in.Delay), nil
}

func (a *Agent) lock(context.Context, *job) (any, string, error) {
	return map[string]any{}, "", a.Sys.Lock()
}
