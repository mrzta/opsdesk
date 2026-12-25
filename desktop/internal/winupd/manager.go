package winupd

import (
	"errors"
	"sync"

	"wintray/internal/safe"
)

// Runner is a backend that runs a whole install job in another process.
type Runner interface {
	Run(ids []string, onProgress func(ProgressLine)) (Result, error)
	Close()
}

// Backend is Windows' update agent behind an interface, so the rules and progress can be
// tested on any computer.
type Backend interface {
	// Search lists updates that are really waiting (IsInstalled=0 and IsHidden=0).
	Search() ([]Item, error)
	// Download fetches the chosen updates, calling progress with n of m (1-based).
	Download(items []Item, progress func(done, total int)) error
	// Install installs the chosen updates without ever restarting the PC.
	Install(items []Item, progress func(done, total int)) (InstallResult, error)
	// Close lets the backend release its thread/apartment.
	Close()
}

// Manager runs one install at a time and keeps the latest progress for the service's status.
type Manager struct {
	backend Backend
	log     func(string, ...any)
	now     func() int64

	mu       sync.Mutex
	running  bool
	progress Progress
}

// NewManager wraps a backend. log may be nil.
func NewManager(backend Backend, log func(string, ...any)) *Manager {
	if log == nil {
		log = func(string, ...any) {}
	}
	return &Manager{backend: backend, log: log, now: nowUnix}
}

// Start begins one run for these update ids. Only one run may be active at a time.
func (m *Manager) Start(ids []string) error {
	clean, err := CleanIDs(ids)
	if err != nil {
		return err
	}
	if m.backend == nil {
		return errors.New("Windows Update is not available on this PC.")
	}
	m.mu.Lock()
	if m.running {
		m.mu.Unlock()
		return errors.New("A Windows update run is already in progress.")
	}
	m.running = true
	m.progress = Progress{State: "searching", Started: m.now(), IDs: clean}
	m.mu.Unlock()
	go m.run(clean)
	return nil
}

func (m *Manager) set(p Progress) {
	m.mu.Lock()
	m.progress = p
	m.mu.Unlock()
}

func (m *Manager) run(ids []string) {
	defer m.backend.Close()
	defer func() {
		m.mu.Lock()
		m.running = false
		m.mu.Unlock()
	}()
	started := m.now()
	// It runs inside the VPN service: a fault here must end this run, not the service and its rules.
	if err := safe.Call(m.log, "updates", func() error { m.steps(started, ids); return nil }); err != nil {
		m.failed(started, ids, 0, 0, err)
	}
}

func (m *Manager) steps(started int64, ids []string) {
	m.set(Progress{State: "searching", Started: started, IDs: ids})
	if runner, ok := m.backend.(Runner); ok {
		res, err := runner.Run(ids, func(p ProgressLine) {
			m.set(Progress{State: p.State, Done: clampProgress(p.Done, p.Total), Total: p.Total, Started: started, IDs: ids})
		})
		if err != nil {
			m.failed(started, ids, 0, 0, err)
			return
		}
		for _, o := range res.Updates {
			if !o.OK || o.Warning {
				tag := "[warn] "
				if !o.OK {
					tag = "[error] "
				}
				m.log(tag+"updates: update %s KB=%s ok=%v warning=%v code=0x%08X", CleanText(o.ID), CleanText(o.KB), o.OK, o.Warning, uint32(o.Code))
			}
		}
		if res.State == "done" {
			p := Progress{State: "done", Done: res.Done, Total: res.Total, Reboot: res.Reboot, Warning: CleanText(res.Warning), Started: started, Finished: m.now(), IDs: ids}
			m.set(p)
			m.log("[info] updates: finished %d update(s), restart needed: %v", res.Done, res.Reboot)
			if p.Warning != "" {
				m.log("[warn] updates: warning: %s", p.Warning)
			}
			return
		}
		msg := CleanText(res.Error)
		if msg == "" {
			msg = "Windows reported a failure."
		}
		m.log("[error] updates: failed: %s", msg)
		m.set(Progress{State: "failed", Done: res.Done, Total: res.Total, Reboot: res.Reboot, Error: msg, Warning: CleanText(res.Warning), Started: started, Finished: m.now(), IDs: ids})
		return
	}
	items, err := m.backend.Search()
	if err != nil {
		m.failed(started, ids, 0, 0, err)
		return
	}
	chosen := Select(items, ids)
	if len(chosen) == 0 {
		m.failed(started, ids, 0, 0, errors.New("None of the chosen updates are waiting any more."))
		return
	}
	total := len(chosen)
	m.log("[info] updates: installing %d of %d chosen", total, len(ids))
	m.set(Progress{State: "downloading", Done: 0, Total: total, Started: started, IDs: ids})
	if err := m.backend.Download(chosen, func(done, total int) {
		m.set(Progress{State: "downloading", Done: clampProgress(done, total), Total: total, Started: started, IDs: ids})
	}); err != nil {
		m.failed(started, ids, 0, total, err)
		return
	}
	m.set(Progress{State: "installing", Done: 0, Total: total, Started: started, IDs: ids})
	res, err := m.backend.Install(chosen, func(done, total int) {
		m.set(Progress{State: "installing", Done: clampProgress(done, total), Total: total, Started: started, IDs: ids})
	})
	if err != nil {
		m.failed(started, ids, 0, total, err)
		return
	}
	done := Progress{State: "done", Done: total, Total: total, Reboot: res.Reboot, Started: started, Finished: m.now(), IDs: ids}
	m.set(done)
	m.log("[info] updates: finished %d update(s), restart needed: %v", total, res.Reboot)
}

func clampProgress(done, total int) int {
	if done < 0 {
		done = 0
	}
	if total > 0 && done > total {
		done = total
	}
	return done
}

func (m *Manager) failed(started int64, ids []string, done, total int, err error) {
	msg := PlainError(err)
	m.log("[error] updates: failed: %s", msg)
	m.set(Progress{State: "failed", Done: done, Total: total, Error: msg, Started: started, Finished: m.now(), IDs: ids})
}

// Status is the latest state of the current or last run; nil before any run.
func (m *Manager) Status() *Progress {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.progress.State == "" {
		return nil
	}
	p := m.progress
	p.IDs = append([]string(nil), m.progress.IDs...)
	return &p
}
