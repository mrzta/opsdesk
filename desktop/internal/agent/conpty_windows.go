//go:build windows

package agent

import (
	"errors"
	"os"
	"runtime"
	"sync"
	"syscall"
	"unsafe"
)

var (
	createPseudoConsole      = kernel32.NewProc("CreatePseudoConsole")
	resizePseudoConsole      = kernel32.NewProc("ResizePseudoConsole")
	closePseudoConsole       = kernel32.NewProc("ClosePseudoConsole")
	initializeAttributeList  = kernel32.NewProc("InitializeProcThreadAttributeList")
	updateAttribute          = kernel32.NewProc("UpdateProcThreadAttribute")
	deleteAttributeList      = kernel32.NewProc("DeleteProcThreadAttributeList")
	createProcess            = kernel32.NewProc("CreateProcessW")
	createJobObject          = kernel32.NewProc("CreateJobObjectW")
	setInformationJobObject  = kernel32.NewProc("SetInformationJobObject")
	assignProcessToJobObject = kernel32.NewProc("AssignProcessToJobObject")
	terminateJobObject       = kernel32.NewProc("TerminateJobObject")
	resumeThread             = kernel32.NewProc("ResumeThread")
)

type startupInfoEx struct {
	syscall.StartupInfo
	attributes *uint64
}

type jobLimits struct { // JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	perProcessUserTime, perJobUserTime int64
	limitFlags                         uint32
	minWorkingSet, maxWorkingSet       uintptr
	activeProcessLimit                 uint32
	affinity                           uintptr
	priorityClass, schedulingClass     uint32
	ioCounters                         [6]uint64
	processMemory, jobMemory           uintptr
	peakProcessMemory, peakJobMemory   uintptr
}

type conpty struct {
	console, job uintptr
	in, out      *os.File
	once         sync.Once
	outOnce      sync.Once
	mu           sync.Mutex // guards console
	exited       chan struct{}
	code         int
}

func coord(cols, rows int) uintptr { return uintptr(uint32(uint16(cols)) | uint32(uint16(rows))<<16) }

// OpenTerminal starts PowerShell in a pseudo console, inside a job object that kills the
// whole tree when it is closed (also if this app dies).
func (*windowsSystem) OpenTerminal(cols, rows int) (Terminal, error) {
	fail := errors.New("Windows could not open a terminal.")
	if createPseudoConsole.Find() != nil {
		return nil, errors.New("This version of Windows is too old for a terminal.")
	}
	var inRead, inWrite, outRead, outWrite syscall.Handle
	if syscall.CreatePipe(&inRead, &inWrite, nil, 0) != nil {
		return nil, fail
	}
	if syscall.CreatePipe(&outRead, &outWrite, nil, 0) != nil {
		syscall.CloseHandle(inRead)
		syscall.CloseHandle(inWrite)
		return nil, fail
	}
	t := &conpty{in: os.NewFile(uintptr(inWrite), "terminal-in"), out: os.NewFile(uintptr(outRead), "terminal-out"), exited: make(chan struct{})}
	hr, _, _ := createPseudoConsole.Call(coord(cols, rows), uintptr(inRead), uintptr(outWrite), 0, uintptr(unsafe.Pointer(&t.console)))
	// The console holds its own copies of these ends.
	syscall.CloseHandle(inRead)
	syscall.CloseHandle(outWrite)
	started := false
	defer func() {
		if started {
			return
		}
		t.in.Close()
		t.out.Close() // first, so closing the console cannot wait for a reader
		if t.console != 0 {
			closePseudoConsole.Call(t.console)
		}
		if t.job != 0 {
			syscall.CloseHandle(syscall.Handle(t.job))
		}
	}()
	if hr != 0 {
		t.console = 0
		return nil, fail
	}

	var size uintptr
	initializeAttributeList.Call(0, 1, 0, uintptr(unsafe.Pointer(&size)))
	if size == 0 {
		return nil, fail
	}
	list := make([]uint64, (size+7)/8)
	if r, _, _ := initializeAttributeList.Call(uintptr(unsafe.Pointer(&list[0])), 1, 0, uintptr(unsafe.Pointer(&size))); r == 0 {
		return nil, fail
	}
	defer deleteAttributeList.Call(uintptr(unsafe.Pointer(&list[0])))
	const pseudoConsoleAttribute = 0x00020016
	if r, _, _ := updateAttribute.Call(uintptr(unsafe.Pointer(&list[0])), 0, pseudoConsoleAttribute, t.console, unsafe.Sizeof(t.console), 0, 0); r == 0 {
		return nil, fail
	}

	t.job, _, _ = createJobObject.Call(0, 0)
	if t.job == 0 {
		return nil, fail
	}
	limits := jobLimits{limitFlags: 0x2000} // KILL_ON_JOB_CLOSE
	if r, _, _ := setInformationJobObject.Call(t.job, 9, uintptr(unsafe.Pointer(&limits)), unsafe.Sizeof(limits)); r == 0 {
		return nil, fail
	}

	// Both strings are fixed: nothing from outside is on the command line.
	shell := systemDir() + `\WindowsPowerShell\v1.0\powershell.exe`
	app, err := syscall.UTF16PtrFromString(shell)
	if err != nil {
		return nil, fail
	}
	line, err := syscall.UTF16FromString(`"` + shell + `" -NoLogo`)
	if err != nil {
		return nil, fail
	}
	var dir *uint16
	if home := os.Getenv("USERPROFILE"); home != "" {
		dir, _ = syscall.UTF16PtrFromString(home)
	}
	si := startupInfoEx{attributes: &list[0]}
	si.Cb = uint32(unsafe.Sizeof(si))
	si.Flags = syscall.STARTF_USESTDHANDLES // none: only the pseudo console
	var pi syscall.ProcessInformation
	const createSuspended, extendedStartupInfo = 0x4, 0x00080000
	r, _, _ := createProcess.Call(uintptr(unsafe.Pointer(app)), uintptr(unsafe.Pointer(&line[0])), 0, 0, 0,
		createSuspended|extendedStartupInfo, 0, uintptr(unsafe.Pointer(dir)),
		uintptr(unsafe.Pointer(&si)), uintptr(unsafe.Pointer(&pi)))
	runtime.KeepAlive(list)
	runtime.KeepAlive(line)
	if r == 0 {
		return nil, fail
	}
	defer syscall.CloseHandle(pi.Thread)
	// In the job before it runs one instruction, so nothing it starts escapes.
	if r, _, _ := assignProcessToJobObject.Call(t.job, uintptr(pi.Process)); r == 0 {
		syscall.TerminateProcess(pi.Process, 1)
		syscall.CloseHandle(pi.Process)
		return nil, fail
	}
	if r, _, _ := resumeThread.Call(uintptr(pi.Thread)); r == ^uintptr(0) {
		syscall.TerminateProcess(pi.Process, 1)
		syscall.CloseHandle(pi.Process)
		return nil, fail
	}
	started = true
	process := pi.Process
	go func() {
		syscall.WaitForSingleObject(process, syscall.INFINITE)
		var code uint32
		if syscall.GetExitCodeProcess(process, &code) != nil {
			code = ^uint32(0) // -1: unknown, never a false "ended normally"
		}
		t.code = int(int32(code))
		syscall.CloseHandle(process)
		close(t.exited)
	}()
	return t, nil
}

func (t *conpty) closeOut() {
	t.outOnce.Do(func() { t.out.Close() })
}

func (t *conpty) Read(p []byte) (int, error) {
	n, err := t.out.Read(p)
	if err != nil {
		t.closeOut()
	}
	return n, err
}

func (t *conpty) Write(p []byte) (int, error) { return t.in.Write(p) }

func (t *conpty) Resize(cols, rows int) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.console != 0 {
		resizePseudoConsole.Call(t.console, coord(cols, rows))
	}
	return nil
}

func (t *conpty) Wait() int {
	<-t.exited
	return t.code
}

// Close kills the tree, then closes the console. The output is still being read while this
// runs, which older Windows needs.
func (t *conpty) Close() error {
	t.once.Do(func() {
		terminateJobObject.Call(t.job, 1)
		t.mu.Lock()
		console := t.console
		t.console = 0
		t.mu.Unlock()
		closePseudoConsole.Call(console)
		t.in.Close()
		t.closeOut()
		syscall.CloseHandle(syscall.Handle(t.job))
	})
	return nil
}
