//go:build windows

// Package window is the app's window: a program of its own (desktop/window, in WinUI 3) that the app starts and talks to
// through two pipes, one message on each line. It never decides anything: state.go makes the view, actions.go checks what comes
// back, and internal/ui runs the same commands as the menu. No other program can reach these pipes, and the window ends with the app.
package window

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/windows"

	"wintray/internal/safe"
)

var (
	user32              = windows.NewLazySystemDLL("user32.dll")
	getForegroundWindow = user32.NewProc("GetForegroundWindow")
	isIconic            = user32.NewProc("IsIconic")
	allowForeground     = user32.NewProc("AllowSetForegroundWindow")
)

// Options are what the app gives the window. There is no token or VPN configuration here. The callbacks run on threads of their own.
type Options struct {
	Logf     func(format string, a ...any)
	OnAction func(Action)
	OnClosed func(failed error) // nil: the person closed it
}

// Controller is one open window. Closing it ends its program.
type Controller struct {
	opts   Options
	cmd    *exec.Cmd
	in     io.WriteCloser
	handle atomic.Uintptr // 0 until it is there
	ended  chan struct{}

	mu   sync.Mutex
	view []byte // the newest one, not sent yet
	last []byte
	show bool
	more chan struct{}
}

// Open starts the window program exe. It keeps its size and place in the file place.
func Open(exe, place string, opts Options) (*Controller, error) {
	c := &Controller{opts: opts, cmd: exec.Command(exe, place), ended: make(chan struct{}), more: make(chan struct{}, 1)}
	in, err := c.cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := c.cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	c.cmd.Stderr = faults(opts.Logf)
	if err := c.cmd.Start(); err != nil {
		return nil, fmt.Errorf("the window could not be opened: %w", err)
	}
	c.in = in
	allowForeground.Call(uintptr(c.cmd.Process.Pid)) // the person just clicked the icon: it may come to the front
	go c.talk()
	go c.listen(out)
	return c, nil
}

// faults writes why the window failed into the app's log.
type faults func(format string, a ...any)

func (f faults) Write(b []byte) (int, error) {
	f("it says: %s", Clean(string(b), 2000))
	return len(b), nil
}

// talk sends what is new. The app never waits for its window.
func (c *Controller) talk() {
	defer safe.Recover(c.opts.Logf, "talking to the window")
	for {
		select {
		case <-c.ended:
			return
		case <-c.more:
		}
		c.mu.Lock()
		view, show := c.view, c.show
		c.view, c.show = nil, false
		c.mu.Unlock()
		var lines []byte
		if view != nil {
			lines = append(append(lines, view...), '\n')
		}
		if show {
			lines = append(lines, "show\n"...)
		}
		if _, err := c.in.Write(lines); err != nil {
			return // it is ending: listen says so
		}
	}
}

func (c *Controller) listen(out io.Reader) {
	defer safe.Recover(c.opts.Logf, "listening to the window")
	lines := bufio.NewScanner(out)
	lines.Buffer(nil, MaxMessage)
	for lines.Scan() {
		var handle uintptr
		if n, _ := fmt.Sscanf(lines.Text(), "window %d", &handle); n == 1 {
			c.handle.Store(handle)
			continue
		}
		a, err := ParseAction(lines.Text())
		if err != nil {
			c.opts.Logf("a message was refused: %v", err)
			continue
		}
		c.opts.OnAction(a)
	}
	err := c.cmd.Wait()
	close(c.ended)
	if err == nil && c.handle.Load() == 0 {
		err = errors.New("it ended before it was there")
	}
	c.opts.OnClosed(err)
}

func (c *Controller) wake() {
	select {
	case c.more <- struct{}{}:
	default:
	}
}

// SetView gives the window what to show.
func (c *Controller) SetView(data []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if bytes.Equal(data, c.last) {
		return
	}
	c.view, c.last = data, data
	c.wake()
}

// Show brings it to the front.
func (c *Controller) Show() {
	allowForeground.Call(uintptr(c.cmd.Process.Pid))
	c.mu.Lock()
	defer c.mu.Unlock()
	c.show = true
	c.wake()
}

// Handle is its window for Windows' own dialogs, 0 when there is none.
func (c *Controller) Handle() uintptr {
	if c == nil {
		return 0
	}
	return c.handle.Load()
}

// OnScreen says whether it is open and not minimised.
func (c *Controller) OnScreen() bool {
	if c == nil {
		return false
	}
	iconic, _, _ := isIconic.Call(c.handle.Load())
	return iconic == 0
}

// InFront says whether the person is looking at it.
func (c *Controller) InFront() bool {
	if c == nil || c.handle.Load() == 0 {
		return false
	}
	front, _, _ := getForegroundWindow.Call()
	return front == c.handle.Load()
}

// Close ends it, and waits for a moment: an update replaces its files.
func (c *Controller) Close() {
	_ = c.in.Close()
	select {
	case <-c.ended:
	case <-time.After(3 * time.Second):
		_ = c.cmd.Process.Kill()
	}
}
