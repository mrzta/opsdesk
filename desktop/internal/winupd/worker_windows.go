//go:build windows

package winupd

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type processBackend struct {
	log    logFunc
	limits Limits
}

// NewWindowsBackend returns the service's backend: every run starts the service's own program
// file again as an updates worker, so COM code never runs inside the VPN service process.
func NewWindowsBackend(logf ...logFunc) Backend {
	var log logFunc
	if len(logf) > 0 {
		log = logf[0]
	}
	return &processBackend{log: log, limits: DefaultLimits}
}

func (b *processBackend) Search() ([]Item, error) {
	return nil, errors.New("Windows Update runs in its worker process.")
}

func (b *processBackend) Download([]Item, func(int, int)) error {
	return errors.New("Windows Update runs in its worker process.")
}

func (b *processBackend) Install([]Item, func(int, int)) (InstallResult, error) {
	return InstallResult{}, errors.New("Windows Update runs in its worker process.")
}

func (b *processBackend) Close() {}

func (b *processBackend) Run(ids []string, onProgress func(ProgressLine)) (Result, error) {
	proc, err := spawnSelf(WorkerArg, b.log)
	if err != nil {
		if b.log != nil {
			b.log("[error] updates worker: could not start: %v", err)
		}
		return Result{}, err
	}
	defer proc.close()
	if b.log != nil {
		b.log("[info] updates worker: started for %d id(s)", len(ids))
	}
	res, err := runInstallProtocol(proc.stdout, proc.stdin, proc.kill, ids, onProgress, b.log, b.limits)
	if err != nil {
		if b.log != nil {
			b.log("[error] updates worker: %v", err)
		}
		_ = proc.finish()
		return Result{}, err
	}
	if b.log != nil {
		tag := "[info] "
		if res.State == "failed" {
			tag = "[error] "
		}
		b.log(tag+"updates worker: result state=%s done=%d total=%d reboot=%v", res.State, res.Done, res.Total, res.Reboot)
		for _, o := range res.Updates {
			tag := "[info] "
			if !o.OK {
				tag = "[error] "
			} else if o.Warning {
				tag = "[warn] "
			}
			b.log(tag+"updates worker: update KB=%s ok=%v warning=%v code=0x%08X", CleanText(o.KB), o.OK, o.Warning, uint32(o.Code))
		}
	}
	if err := proc.finish(); err != nil && b.log != nil {
		b.log("[warn] updates worker: exit: %v", err)
	}
	return res, nil
}

type childProc struct {
	cmd        *exec.Cmd
	stdin      io.WriteCloser
	stdout     io.ReadCloser
	stderr     io.ReadCloser
	job        windows.Handle
	log        logFunc
	stderrDone chan struct{}
	waitOnce   sync.Once
	waitErr    error
}

func spawnSelf(arg string, logf logFunc) (*childProc, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, errors.New("the program's own file could not be found.")
	}
	cmd := exec.Command(exe, arg) // no shell: one fixed argument
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.CREATE_NO_WINDOW | windows.BELOW_NORMAL_PRIORITY_CLASS,
	}
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, fmt.Errorf("Windows Update worker job could not be made: %w", err)
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		windows.CloseHandle(job)
		return nil, fmt.Errorf("Windows Update worker job could not be limited: %w", err)
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		windows.CloseHandle(job)
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		windows.CloseHandle(job)
		return nil, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		windows.CloseHandle(job)
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		_ = stderr.Close()
		windows.CloseHandle(job)
		return nil, fmt.Errorf("Windows Update worker could not start: %w", err)
	}
	ph, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		windows.CloseHandle(job)
		return nil, fmt.Errorf("Windows Update worker could not be assigned: %w", err)
	}
	err = windows.AssignProcessToJobObject(job, ph)
	windows.CloseHandle(ph)
	if err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		windows.CloseHandle(job)
		return nil, fmt.Errorf("Windows Update worker could not be assigned to its job: %w", err)
	}
	p := &childProc{cmd: cmd, stdin: stdin, stdout: stdout, stderr: stderr, job: job, log: logf, stderrDone: make(chan struct{})}
	go func() {
		defer close(p.stderrDone)
		readStderr(p.stderr, logf)
	}()
	return p, nil
}

func readStderr(r io.Reader, logf logFunc) {
	if logf == nil {
		_, _ = io.Copy(io.Discard, r)
		return
	}
	br := bufio.NewReader(r)
	for {
		line, err := br.ReadString('\n')
		if len(line) > 0 {
			line = strings.TrimRight(line, "\r\n")
			if len(line) > 1000 {
				line = line[:1000]
			}
			if line != "" {
				logf("worker: %s", line)
			}
		}
		if err != nil {
			return
		}
	}
}

func (p *childProc) kill() {
	if p.job != 0 {
		_ = windows.TerminateJobObject(p.job, 1)
	}
	if p.cmd != nil && p.cmd.Process != nil {
		_ = p.cmd.Process.Kill()
	}
}

func (p *childProc) finish() error {
	p.waitOnce.Do(func() {
		done := make(chan error, 1)
		go func() { done <- p.cmd.Wait() }()
		select {
		case err := <-done:
			p.waitErr = err
		case <-time.After(5 * time.Second):
			p.kill()
			<-done
			p.waitErr = errors.New("Windows Update worker did not exit.")
		}
		if p.job != 0 {
			_ = windows.CloseHandle(p.job)
			p.job = 0
		}
		<-p.stderrDone
	})
	return p.waitErr
}

func (p *childProc) close() {
	p.kill()
	_ = p.finish()
}

func stdinIsPipe() bool {
	t, err := windows.GetFileType(windows.Handle(os.Stdin.Fd()))
	return err == nil && t == windows.FILE_TYPE_PIPE
}

func runsAsSystem() bool {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return false
	}
	return strings.EqualFold(u.User.Sid.String(), "S-1-5-18")
}

func stderrLogger(prefix string) logFunc {
	return func(format string, a ...any) {
		line := fmt.Sprintf(format, a...)
		line = strings.NewReplacer("\r", " ", "\n", " ").Replace(line)
		if len(line) > 1000 {
			line = line[:1000]
		}
		fmt.Fprintf(os.Stderr, "%s %s\n", prefix, line)
	}
}

// RunServiceWorker is the service's fixed --updates-worker entry point. It refuses unless it
// was started by the VPN service: LocalSystem and with a pipe on stdin.
func RunServiceWorker() error {
	if !stdinIsPipe() || !runsAsSystem() {
		return errors.New("the Windows Update worker was not started by the VPN service")
	}
	logf := stderrLogger("updates")
	engine := newWindowsEngine(logf)
	return serveInstall(os.Stdin, os.Stdout, engine, logf)
}

// RunReadWorker is the tray app's fixed --updates-read entry point: a child of the tray itself.
func RunReadWorker() error {
	if !stdinIsPipe() {
		return errors.New("the Windows Update reader was not started by the app")
	}
	logf := stderrLogger("updates")
	br := newBufReader(os.Stdin)
	data, err := readLine(br)
	if err != nil {
		return err
	}
	var req ReadRequest
	if err := strictDecode(data, &req); err != nil {
		return err
	}
	if !req.Asked {
		if reason := skipReason(); reason != "" {
			return writeJSONLine(os.Stdout, ReadResultLine{Type: "result", Skipped: reason})
		}
	}
	rec, err := readOnce(logf)
	if err != nil {
		var ce *CodeError
		var code int32
		if errors.As(err, &ce) {
			code = ce.Code
		}
		return writeJSONLine(os.Stdout, ReadResultLine{Type: "result", Error: CleanText(err.Error()), Code: code})
	}
	return writeJSONLine(os.Stdout, ReadResultLine{Type: "result", Record: &rec})
}
