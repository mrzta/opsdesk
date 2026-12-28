//go:build windows

package agent

import (
	"math"
	"os"
	"runtime"
	"sort"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// Readings come from Windows' own calls; nothing is started to collect them. What cannot
// be read is left out. Temperature needs administrator rights, so it is never sent.
var (
	iphlpapi         = syscall.NewLazyDLL("iphlpapi.dll")
	getIfTable2      = iphlpapi.NewProc("GetIfTable2")
	freeMibTable     = iphlpapi.NewProc("FreeMibTable")
	getSystemTimes   = kernel32.NewProc("GetSystemTimes")
	memoryStatus     = kernel32.NewProc("GlobalMemoryStatusEx")
	getLogicalDrives = kernel32.NewProc("GetLogicalDrives")
	getDiskFreeSpace = kernel32.NewProc("GetDiskFreeSpaceExW")
	getTickCount64   = kernel32.NewProc("GetTickCount64")
	processMemory    = kernel32.NewProc("K32GetProcessMemoryInfo")
)

type sampler struct {
	mu          sync.Mutex
	idle, total uint64
	procs       map[uint32]uint64
	procsAt     time.Time
}

func ticks(f syscall.Filetime) uint64 { return uint64(f.HighDateTime)<<32 | uint64(f.LowDateTime) }

func percent(part, whole uint64) float64 {
	if whole == 0 {
		return 0
	}
	return math.Round(1000*math.Min(1, float64(part)/float64(whole))) / 10
}

func systemTimes() (idle, total uint64, ok bool) {
	var i, k, u syscall.Filetime
	r, _, _ := getSystemTimes.Call(uintptr(unsafe.Pointer(&i)), uintptr(unsafe.Pointer(&k)), uintptr(unsafe.Pointer(&u)))
	return ticks(i), ticks(k) + ticks(u), r != 0 // kernel time includes idle
}

func (s *sampler) cpu() (float64, bool) {
	if s.total == 0 {
		var ok bool
		if s.idle, s.total, ok = systemTimes(); !ok {
			return 0, false
		}
		time.Sleep(time.Second)
	}
	idle, total, ok := systemTimes()
	if !ok || total <= s.total {
		return 0, false
	}
	dt, di := total-s.total, idle-s.idle
	s.idle, s.total = idle, total
	if di > dt {
		return 0, false
	}
	return percent(dt-di, dt), true
}

func memory() (map[string]any, uint64) {
	var m struct {
		length, load                                                       uint32
		total, avail, totalPage, availPage, totalVirt, availVirt, availExt uint64
	}
	m.length = uint32(unsafe.Sizeof(m))
	if r, _, _ := memoryStatus.Call(uintptr(unsafe.Pointer(&m))); r == 0 || m.total == 0 {
		return nil, 0
	}
	used := m.total - m.avail
	return map[string]any{"total": m.total, "used": used, "pct": percent(used, m.total)}, m.total
}

// disks reports fixed drives only; "root" is the one Windows is on.
func disks() map[string]any {
	mask, _, _ := getLogicalDrives.Call()
	system := systemDir()[:2]
	var mounts []map[string]any
	var root, worst map[string]any
	var worstPct float64
	for i := 0; i < 26; i++ {
		if mask&(1<<i) == 0 {
			continue
		}
		drive := string(rune('A'+i)) + ":"
		p, err := syscall.UTF16PtrFromString(drive + "\\")
		if err != nil {
			continue
		}
		if kind, _, _ := getDriveType.Call(uintptr(unsafe.Pointer(p))); kind != driveFixed {
			continue
		}
		var free, total, totalFree uint64
		r, _, _ := getDiskFreeSpace.Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&free)), uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&totalFree)))
		if r == 0 || total == 0 {
			continue
		}
		pct := percent(total-free, total)
		m := map[string]any{"mount": drive, "device": drive, "total": total, "used": total - free, "free": free, "pct": pct}
		mounts = append(mounts, m)
		if drive == system {
			root = m
		}
		if worst == nil || pct > worstPct {
			worst, worstPct = m, pct
		}
	}
	if root == nil {
		return nil
	}
	return map[string]any{"root": root, "worst": worst, "mounts": mounts[:min(len(mounts), 12)]}
}

// network totals the bytes of hardware adapters that are up, so the VPN is not counted twice.
func network() map[string]any {
	const rowSize, flagsAt, statusAt, inAt, outAt = 1352, 1152, 1156, 1208, 1280 // MIB_IF_ROW2
	if getIfTable2.Find() != nil {
		return nil
	}
	var table unsafe.Pointer
	if r, _, _ := getIfTable2.Call(uintptr(unsafe.Pointer(&table))); r != 0 || table == nil {
		return nil
	}
	defer freeMibTable.Call(uintptr(table))
	n := int(*(*uint32)(table))
	var rx, tx uint64
	for i := 0; i < n && i < 1024; i++ {
		row := unsafe.Add(table, 8+i*rowSize)
		if *(*byte)(unsafe.Add(row, flagsAt))&1 == 0 || *(*uint32)(unsafe.Add(row, statusAt)) != 1 {
			continue
		}
		rx += *(*uint64)(unsafe.Add(row, inAt))
		tx += *(*uint64)(unsafe.Add(row, outAt))
	}
	return map[string]any{"rx_bytes": rx, "tx_bytes": tx}
}

// processes lists the busiest ones this account may look at, by CPU since the last reading.
func (s *sampler) processes() []map[string]any {
	snap, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer syscall.CloseHandle(snap)
	now := time.Now()
	var elapsed uint64
	if !s.procsAt.IsZero() && now.After(s.procsAt) {
		elapsed = uint64(now.Sub(s.procsAt) / 100) // Windows counts in 100 ns
	}
	seen := map[uint32]uint64{}
	type row struct {
		name string
		cpu  float64
		mem  uint64
	}
	var rows []row
	var e syscall.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = syscall.Process32First(snap, &e); err == nil; err = syscall.Process32Next(snap, &e) {
		h, err := syscall.OpenProcess(0x1000 /* QUERY_LIMITED_INFORMATION */, false, e.ProcessID)
		if err != nil {
			continue
		}
		var created, exited, kernel, user syscall.Filetime
		var mem struct {
			size, faults uint32
			counts       [8]uintptr // counts[1] is the working set
		}
		mem.size = uint32(unsafe.Sizeof(mem))
		terr := syscall.GetProcessTimes(h, &created, &exited, &kernel, &user)
		r, _, _ := processMemory.Call(uintptr(h), uintptr(unsafe.Pointer(&mem)), uintptr(mem.size))
		syscall.CloseHandle(h)
		if terr != nil || r == 0 {
			continue
		}
		used := ticks(kernel) + ticks(user)
		seen[e.ProcessID] = used
		cpu := 0.0
		if before, ok := s.procs[e.ProcessID]; ok && elapsed > 0 && used >= before {
			cpu = percent(used-before, elapsed*uint64(runtime.NumCPU()))
		}
		rows = append(rows, row{syscall.UTF16ToString(e.ExeFile[:]), cpu, uint64(mem.counts[1])})
	}
	s.procs, s.procsAt = seen, now
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].cpu != rows[j].cpu {
			return rows[i].cpu > rows[j].cpu
		}
		return rows[i].mem > rows[j].mem
	})
	out := []map[string]any{}
	for _, r := range rows[:min(len(rows), 8)] {
		out = append(out, map[string]any{"name": r.name, "cpu": r.cpu, "mem": r.mem})
	}
	return out
}

func (s *windowsSystem) Metrics() map[string]any {
	s.sampler.mu.Lock()
	defer s.sampler.mu.Unlock()
	name, _ := os.Hostname()
	system, version := edition()
	up, _, _ := getTickCount64.Call()
	host := map[string]any{"name": name, "os": system + " " + version, "vcpus": runtime.NumCPU(), "uptime": up / 1000}
	m := map[string]any{"schema": 1, "ts": time.Now().Unix(), "host": host}
	if v, ok := s.sampler.cpu(); ok {
		m["cpu"] = v
	}
	if mem, total := memory(); mem != nil {
		m["mem"], host["ram_total"] = mem, total
	}
	if d := disks(); d != nil {
		m["disk"] = d
	}
	if n := network(); n != nil {
		m["network"] = n
	}
	if p := s.sampler.processes(); p != nil {
		m["processes"] = p
	}
	return m
}
