//go:build windows

package winupd

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows/registry"
)

const searchCriteria = "IsInstalled=0 and IsHidden=0"

var kbPattern = regexp.MustCompile(`(?i)\bKB\d{5,}\b`)

// Read runs the tray app's Windows Update read in a child process of the tray itself, so a
// COM fault cannot close the tray or its VPN icon. asked skips the battery/metered guard.
func Read(ctx context.Context, asked bool, logf ...logFunc) (Record, error) {
	var log logFunc
	if len(logf) > 0 {
		log = logf[0]
	}
	if !asked {
		if reason := skipReason(); reason != "" {
			return Record{}, &Skipped{Reason: reason}
		}
	}
	proc, err := spawnSelf(ReadWorkerArg, log)
	if err != nil {
		return Record{}, err
	}
	defer proc.close()
	rec, err := runReadProtocol(ctx, proc.stdout, proc.stdin, proc.kill, asked, log, defaultReadLimit)
	if err != nil {
		if log != nil {
			log("worker: %v", err)
		}
		_ = proc.finish()
		return Record{}, err
	}
	if err := proc.finish(); err != nil && log != nil {
		log("worker: exit after answer: %v", err)
	}
	return rec, nil
}

func readOnce(logf logFunc) (Record, error) {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	_, searcher, cleanup, err := openUpdateSession(logf)
	if err != nil {
		return Record{}, err
	}
	defer cleanup()
	rec := Record{Checked: nowTime(), OK: true}
	rec.Edition, rec.Build = windowsName()
	rec.Restart = restartPending()
	rec.ActiveHours = activeHours()

	criteria, err := stringArg(searchCriteria)
	if err != nil {
		return Record{}, err
	}
	res, err := searcher.callObj("Search", criteria)
	if err != nil {
		return Record{}, err
	}
	defer res.release()
	coll, err := res.getObj("Updates")
	if err != nil {
		return Record{}, err
	}
	defer coll.release()
	count, err := coll.getLong("Count")
	if err != nil {
		return Record{}, err
	}
	logf("search returned %d update(s)", count)
	for i := int32(0); i < count && len(rec.Waiting) < MaxWaiting; i++ {
		upd, err := coll.getObj("Item", vInt32(i))
		if err != nil {
			logf("search item %d skipped: %v", i, err)
			continue
		}
		item, wait, err := readUpdate(upd, logf)
		upd.release()
		if err != nil {
			logf("search item %d skipped: %v", i, err)
			continue
		}
		if item.Kind == "" {
			continue
		}
		rec.Waiting = append(rec.Waiting, wait)
	}

	hist, err := searcher.callObj("QueryHistory", vInt32(0), vInt32(MaxRecent))
	if err == nil {
		defer hist.release()
		hcount, e := hist.getLong("Count")
		if e != nil {
			logf("history count failed: %v", e)
		} else {
			logf("history returned %d entries", hcount)
			for i := int32(0); i < hcount && len(rec.Recent) < MaxRecent; i++ {
				entry, e := hist.getObj("Item", vInt32(i))
				if e != nil {
					logf("history item %d skipped: %v", i, e)
					continue
				}
				title, _ := entry.getString("Title")
				date, _ := entry.getDate("Date")
				code, _ := entry.getLong("HResult")
				resultCode, _ := entry.getLong("ResultCode")
				entry.release()
				kb := ""
				if m := kbPattern.FindString(title); m != "" {
					kb = strings.ToUpper(m)
				}
				codeText := "0"
				if code != 0 {
					codeText = fmt.Sprintf("0x%08X", uint32(code))
				}
				rec.Recent = append(rec.Recent, Recent{
					Title: CleanText(title), KB: kb, At: UnixFromDate(date),
					OK: code == 0 && resultCode == 2, Code: codeText,
				})
			}
		}
	} else {
		logf("history query failed: %v", err)
	}
	return Normalize(rec), nil
}

// readUpdate reads one IUpdate. A missing/odd optional property never fails the whole search.
func readUpdate(upd disp, logf logFunc) (Item, Waiting, error) {
	title, err := upd.getString("Title")
	if err != nil {
		return Item{}, Waiting{}, err
	}
	hidden, err := upd.getBool("IsHidden")
	if err != nil {
		logf("IsHidden skipped: %v", err)
	}
	installed, err := upd.getBool("IsInstalled")
	if err != nil {
		logf("IsInstalled skipped: %v", err)
	}
	if hidden || installed {
		return Item{}, Waiting{}, errors.New("not waiting")
	}
	id := ""
	if ident, e := upd.getObj("Identity"); e == nil {
		id, _ = ident.getString("UpdateID")
		ident.release()
	} else {
		logf("Identity skipped: %v", e)
	}
	if id == "" {
		return Item{}, Waiting{}, errors.New("no update id")
	}
	var cats []string
	if cc, e := upd.getObj("Categories"); e == nil {
		if n, e2 := cc.getLong("Count"); e2 == nil {
			for i := int32(0); i < n && i < 12; i++ {
				if cat, e3 := cc.getObj("Item", vInt32(i)); e3 == nil {
					if name, e4 := cat.getString("Name"); e4 == nil {
						cats = append(cats, name)
					}
					cat.release()
				}
			}
		}
		cc.release()
	} else {
		logf("Categories skipped: %v", e)
	}
	kb := ""
	if kbs, e := upd.getObj("KBArticleIDs"); e == nil {
		if list, e2 := readStringCollection(kbs); e2 == nil && len(list) > 0 {
			kb = strings.TrimSpace(list[0])
			if kb != "" && !strings.HasPrefix(strings.ToUpper(kb), "KB") {
				kb = "KB" + kb
			}
		}
		kbs.release()
	} else {
		logf("KBArticleIDs skipped: %v", e)
	}
	driver := false
	if typ, e := upd.getLong("Type"); e == nil && typ == 2 {
		driver = true
	} else if e != nil {
		logf("Type skipped: %v", e)
	}
	severity, err := upd.getString("MsrcSeverity")
	if err != nil {
		logf("MsrcSeverity skipped: %v", err)
	}
	kind := Classify(driver, cats, title, severity)
	downloaded, err := upd.getBool("IsDownloaded")
	if err != nil {
		logf("IsDownloaded skipped: %v", err)
	}
	reboot := false
	if beh, e := upd.getObj("InstallationBehavior"); e == nil {
		if rb, e2 := beh.getLong("RebootBehavior"); e2 == nil {
			reboot = rb != 0
		} else {
			logf("RebootBehavior skipped: %v", e2)
		}
		beh.release()
	} else {
		logf("InstallationBehavior skipped: %v", e)
	}
	size, err := upd.getDecimal("MinDownloadSize")
	if err != nil {
		logf("MinDownloadSize skipped: %v", err)
	}
	if max, e := upd.getDecimal("MaxDownloadSize"); e == nil && max > size {
		size = max
	} else if e != nil {
		logf("MaxDownloadSize skipped: %v", e)
	}
	date, err := upd.getDate("LastDeploymentChangeTime")
	if err != nil {
		logf("LastDeploymentChangeTime skipped: %v", err)
	}
	item := Item{ID: id, Title: CleanText(title), KB: CleanText(kb), Kind: kind, Size: size, Restart: reboot, Downloaded: downloaded}
	wait := Waiting{
		ID: item.ID, Title: item.Title, KB: item.KB, Kind: item.Kind, Size: size,
		Restart: reboot, Downloaded: downloaded, Since: UnixFromDate(date),
	}
	return item, wait, nil
}

func skipReason() string {
	var ps struct {
		ACLineStatus     byte
		BatteryFlag      byte
		BatteryLifePct   byte
		SystemStatusFlag byte
		BatteryLifeTime  uint32
		BatteryFullLife  uint32
	}
	if r, _, _ := getPowerStatus.Call(uintptr(unsafe.Pointer(&ps))); r != 0 &&
		ps.ACLineStatus == 0 && ps.BatteryLifePct != 255 && ps.BatteryLifePct < 30 {
		return "on battery below 30 %"
	}
	var hint struct {
		Level       int32
		Cost        int32
		Approaching byte
		OverLimit   byte
		Roaming     byte
		_           byte
	}
	if r, _, _ := connectivityHint.Call(uintptr(unsafe.Pointer(&hint))); r == 0 &&
		(hint.Cost == 2 || hint.Cost == 3) { // fixed or variable charge: metered
		return "on a metered connection"
	}
	return ""
}

func regString(path, name string) string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return ""
	}
	defer k.Close()
	s, _, err := k.GetStringValue(name)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(s)
}

func regDWORD(path, name string) (uint32, bool) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return 0, false
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue(name)
	if err != nil {
		return 0, false
	}
	return uint32(v), true
}

func regKeyExists(path string) bool {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return false
	}
	k.Close()
	return true
}

func windowsName() (edition, build string) {
	const key = `SOFTWARE\Microsoft\Windows NT\CurrentVersion`
	edition = regString(key, "ProductName")
	buildNum := regString(key, "CurrentBuildNumber")
	release := regString(key, "DisplayVersion")
	if n, _ := strconv.Atoi(buildNum); n >= 22000 {
		edition = strings.Replace(edition, "Windows 10", "Windows 11", 1)
	}
	build = release
	if build == "" {
		build = buildNum
	}
	if edition == "" {
		edition = "Windows"
	}
	return CleanText(edition), CleanText(build)
}

func restartPending() bool {
	return regKeyExists(`SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending`) ||
		regKeyExists(`SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired`)
}

func activeHours() []int {
	const key = `SOFTWARE\Microsoft\WindowsUpdate\UX\Settings`
	start, ok1 := regDWORD(key, "ActiveHoursStart")
	end, ok2 := regDWORD(key, "ActiveHoursEnd")
	if !ok1 || !ok2 || start > 23 || end > 24 {
		return nil
	}
	return []int{int(start), int(end)}
}

// windowsEngine is what runs inside the worker child process: it searches again, then downloads
// and installs only the chosen updates, one at a time, never restarting the PC.
type windowsEngine struct {
	log        logFunc
	session    disp
	searcher   disp
	downloader disp
	installer  disp
	cleanup    func()
	updates    []disp
}

func newWindowsEngine(logf logFunc) WorkerEngine { return &windowsEngine{log: logf} }

func (b *windowsEngine) Close() {
	for _, u := range b.updates {
		u.release()
	}
	b.updates = nil
	if b.downloader.ok() {
		b.downloader.release()
		b.downloader = disp{}
	}
	if b.installer.ok() {
		b.installer.release()
		b.installer = disp{}
	}
	if b.cleanup != nil {
		b.cleanup()
		b.cleanup = nil
	}
	b.session, b.searcher = disp{}, disp{}
}

func (b *windowsEngine) Search() ([]Item, error) {
	b.Close()
	session, searcher, cleanup, err := openUpdateSession(b.log)
	if err != nil {
		return nil, err
	}
	b.session, b.searcher, b.cleanup = session, searcher, cleanup
	criteria, err := stringArg(searchCriteria)
	if err != nil {
		return nil, err
	}
	res, err := searcher.callObj("Search", criteria)
	if err != nil {
		return nil, err
	}
	defer res.release()
	coll, err := res.getObj("Updates")
	if err != nil {
		return nil, err
	}
	defer coll.release()
	count, err := coll.getLong("Count")
	if err != nil {
		return nil, err
	}
	if b.log != nil {
		b.log("[info] search returned %d update(s)", count)
	}
	var items []Item
	for i := int32(0); i < count && len(items) < MaxWaiting; i++ {
		upd, err := coll.getObj("Item", vInt32(i))
		if err != nil {
			if b.log != nil {
				b.log("search item %d skipped: %v", i, err)
			}
			continue
		}
		item, _, err := readUpdate(upd, b.log)
		if err != nil {
			upd.release()
			if b.log != nil {
				b.log("search item %d skipped: %v", i, err)
			}
			continue
		}
		item.Ref = upd
		b.updates = append(b.updates, upd)
		items = append(items, item)
	}
	return items, nil
}

func (b *windowsEngine) collectionFor(item Item) (disp, error) {
	col, err := coCreate(clsidUpdateCollection, b.log)
	if err != nil {
		return disp{}, err
	}
	upd, ok := item.Ref.(disp)
	if !ok || !upd.ok() {
		col.release()
		return disp{}, errors.New("An update is no longer available.")
	}
	if err := addUpdate(col, upd); err != nil {
		col.release()
		return disp{}, err
	}
	return col, nil
}

func evaluateResult(stage string, hr, rc int32) (warn bool, err error) {
	if rc == 3 {
		return true, nil
	}
	if rc != 2 {
		if hr < 0 {
			return false, &CodeError{Code: hr}
		}
		return false, &CodeError{Code: int32(-2146498270)} // not succeeded
	}
	if hr < 0 {
		return false, &CodeError{Code: hr}
	}
	return false, nil
}

func (b *windowsEngine) Download(item Item) (bool, error) {
	if !b.downloader.ok() {
		down, err := b.session.callObj("CreateUpdateDownloader")
		if err != nil {
			return false, err
		}
		b.downloader = down
	}
	col, err := b.collectionFor(item)
	if err != nil {
		return false, err
	}
	defer col.release()
	if err := b.downloader.put("Updates", objectArg(col)); err != nil {
		return false, err
	}
	res, err := b.downloader.callObj("Download")
	if err != nil {
		return false, err
	}
	defer res.release()
	hr, e1 := res.getLong("HResult")
	rc, e2 := res.getLong("ResultCode")
	if e1 != nil {
		return false, e1
	}
	if e2 != nil {
		return false, e2
	}
	if b.log != nil {
		b.log("download ResultCode=%d HResult=0x%08X", rc, uint32(hr))
	}
	return evaluateResult("download", hr, rc)
}

func (b *windowsEngine) Install(item Item) (reboot, warn bool, err error) {
	upd, ok := item.Ref.(disp)
	if !ok || !upd.ok() {
		return false, false, errors.New("An update is no longer available.")
	}
	// EULA: accept only when EulaAccepted is false, and only for this chosen update.
	accepted, err := upd.getBool("EulaAccepted")
	if err != nil {
		return false, false, err
	}
	if !accepted {
		if err := upd.callVoid("AcceptEula"); err != nil {
			return false, false, err
		}
		if b.log != nil {
			b.log("[info] EULA accepted for %s", logLabel(item, 0))
		}
	} else if b.log != nil {
		b.log("[info] EULA already accepted for %s", logLabel(item, 0))
	}
	if !b.installer.ok() {
		inst, err := b.session.callObj("CreateUpdateInstaller")
		if err != nil {
			return false, false, err
		}
		b.installer = inst
		if err := b.installer.put("IsForced", vBool(false)); err != nil {
			return false, false, err
		}
		if err := b.installer.put("AllowSourcePrompts", vBool(false)); err != nil {
			return false, false, err
		}
	}
	col, err := b.collectionFor(item)
	if err != nil {
		return false, false, err
	}
	defer col.release()
	if err := b.installer.put("Updates", objectArg(col)); err != nil {
		return false, false, err
	}
	res, err := b.installer.callObj("Install")
	if err != nil {
		return false, false, err
	}
	defer res.release()
	hr, e1 := res.getLong("HResult")
	rebootRequired, e2 := res.getBool("RebootRequired")
	rc, e3 := res.getLong("ResultCode")
	if e1 != nil {
		return false, false, e1
	}
	if e2 != nil {
		return false, false, e2
	}
	if e3 != nil {
		return false, false, e3
	}
	if b.log != nil {
		b.log("install ResultCode=%d HResult=0x%08X RebootRequired=%v", rc, uint32(hr), rebootRequired)
	}
	warn, err = evaluateResult("install", hr, rc)
	if err != nil {
		return false, false, err
	}
	return rebootRequired, warn, nil
}
