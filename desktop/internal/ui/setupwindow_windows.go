package ui

import (
	"runtime"
	"syscall"
	"unsafe"

	"wintray/brand"
	"wintray/internal/safe"
	webwindow "wintray/internal/window"
)

// setupWindow draws a setupView with ordinary Windows controls. It decides nothing.
type setupWindow struct {
	hwnd    uintptr
	press   func(button int) // on the UI thread
	view    setupView
	scheme  string
	colours palette
	fonts   [2]uintptr // normal, heading
	dpi     int
	item    map[int]uintptr
	texts   map[int]string
	first   bool    // not shown yet
	last    uintptr // the control that had the keyboard
}

// Control numbers; the buttons are 1 to 6.
const (
	idHeading = 10 + iota
	idText
	idProblem
	idLabelAddress
	idAddress
	idLabelCode
	idCode
	idRoute
	idNetworks
	idLeaksNote
	idKillNote
	idSteps = 40 // three per step: mark, text, word
	maxStep = 6
)

var (
	gdi32   = syscall.NewLazyDLL("gdi32.dll")
	dwmapi  = syscall.NewLazyDLL("dwmapi.dll")
	setupOf = map[uintptr]*setupWindow{}

	setupClass uintptr // registered once
)

// call is for the many small calls below: a missing one (an older Windows) gives 0.
//
//go:uintptrescapes
func call(dll *syscall.LazyDLL, name string, args ...uintptr) uintptr {
	p := dll.NewProc(name)
	if p.Find() != nil {
		return 0
	}
	r, _, _ := p.Call(args...)
	return r
}

type rect struct{ Left, Top, Right, Bottom int32 }

// palette holds COLORREFs (0x00BBGGRR) and the brush for the background.
type palette struct {
	back, text, muted, line, field, accent, onAccent, good, bad uint32
	brush, fieldBrush                                           uintptr
}

func readPalette(scheme string) palette {
	c := webwindow.Colours(scheme)
	p := palette{back: c.Page, text: c.Text, muted: c.Soft, line: c.Line, field: c.Raised,
		accent: c.Primary, onAccent: c.OnPrimary, good: c.Good, bad: c.Bad}
	if highContrast() { // only the person's own colours
		sys := func(i uintptr) uint32 { return uint32(call(user32, "GetSysColor", i)) }
		p.back, p.text, p.field = sys(5), sys(8), sys(5)
		p.muted, p.line, p.good, p.bad = p.text, p.text, p.text, p.text
		p.accent, p.onAccent = sys(13), sys(14)
	}
	p.brush = call(gdi32, "CreateSolidBrush", uintptr(p.back))
	p.fieldBrush = call(gdi32, "CreateSolidBrush", uintptr(p.field))
	return p
}

func (p *palette) free() {
	call(gdi32, "DeleteObject", p.brush)
	call(gdi32, "DeleteObject", p.fieldBrush)
}

// px turns a size at 100% into pixels at this window's scaling.
func (w *setupWindow) px(n int) int { return (n*w.dpi + 48) / 96 }

func (w *setupWindow) makeFonts() {
	old := w.fonts
	type logFont struct {
		Height, Width, Escapement, Orientation, Weight int32
		Flags                                          [8]byte
		Face                                           [32]uint16
	}
	type metrics struct { // NONCLIENTMETRICSW
		Size                                          uint32
		Border, ScrollWidth, ScrollHeight, CapW, CapH int32
		Caption                                       logFont
		SmCapW, SmCapH                                int32
		SmCaption                                     logFont
		MenuW, MenuH                                  int32
		Menu, Status, Message                         logFont
		PaddedBorder                                  int32
	}
	var m metrics
	m.Size = uint32(unsafe.Sizeof(m))
	font := logFont{Weight: 400}
	if call(user32, "SystemParametersInfoForDpi", 0x29, uintptr(m.Size), uintptr(unsafe.Pointer(&m)), 0, uintptr(w.dpi)) != 0 {
		font = m.Message
	} else {
		font.Height = -int32(w.px(12))
		CopyUTF16(font.Face[:], "Segoe UI")
	}
	w.fonts[0] = call(gdi32, "CreateFontIndirectW", uintptr(unsafe.Pointer(&font)))
	font.Height, font.Weight = font.Height*3/2, 600
	w.fonts[1] = call(gdi32, "CreateFontIndirectW", uintptr(unsafe.Pointer(&font)))
	for id, h := range w.item {
		f := w.fonts[0]
		if id == idHeading {
			f = w.fonts[1]
		}
		sendMessage(h, 0x30, f, 0) // WM_SETFONT
	}
	for _, f := range old {
		if f != 0 {
			call(gdi32, "DeleteObject", f)
		}
	}
}

func sendMessage(h uintptr, msg uint32, wparam, lparam uintptr) uintptr {
	return call(user32, "SendMessageW", h, uintptr(msg), wparam, lparam)
}

const (
	setupStyle   = 0x02CA0000 // CAPTION | SYSMENU | MINIMIZEBOX | CLIPCHILDREN
	setupExStyle = 0x00050000 // APPWINDOW (a taskbar button) | CONTROLPARENT
)

// newSetupWindow makes the window, hidden until its first show.
func newSetupWindow(press func(int), scheme string) *setupWindow {
	scheme = webwindow.NormalizeScheme(scheme)
	instance, _, _ := getModuleHandle.Call(0)
	class := ptr(brand.This.Tray + "Setup")
	icon := call(user32, "LoadIconW", instance, 1)
	if setupClass == 0 {
		c := wndClassEx{WndProc: syscall.NewCallback(setupProc), Instance: instance, ClassName: class, Icon: icon,
			Cursor: call(user32, "LoadCursorW", 0, 32512)}
		c.Size = uint32(unsafe.Sizeof(c))
		setupClass, _, _ = registerClass.Call(uintptr(unsafe.Pointer(&c)))
	}
	title := ptr(brand.This.Full)
	const useDefault = 0x80000000
	hwnd, _, _ := createWindow.Call(setupExStyle, uintptr(unsafe.Pointer(class)), uintptr(unsafe.Pointer(title)), setupStyle,
		useDefault, useDefault, 100, 100, 0, 0, instance, 0)
	runtime.KeepAlive(class)
	runtime.KeepAlive(title)
	if hwnd == 0 {
		return nil
	}
	w := &setupWindow{hwnd: hwnd, press: press, scheme: scheme, item: map[int]uintptr{}, texts: map[int]string{}, first: true, colours: readPalette(scheme)}
	if w.dpi = int(call(user32, "GetDpiForWindow", hwnd)); w.dpi == 0 {
		w.dpi = 96
	}
	// The order is the order of the Tab key and of a screen reader.
	const child, tab, noPrefix, owner = 0x40000000, 0x00010000, 0x80, 0xB
	add := func(id int, kind string, style uintptr) {
		k, none := ptr(kind), ptr("")
		h, _, _ := createWindow.Call(0, uintptr(unsafe.Pointer(k)), uintptr(unsafe.Pointer(none)), child|style, 0, 0, 0, 0, hwnd, uintptr(id), instance, 0)
		runtime.KeepAlive(k)
		runtime.KeepAlive(none)
		w.item[id] = h
	}
	for _, id := range []int{idHeading, idText, idProblem, idLabelAddress} {
		add(id, "STATIC", noPrefix)
	}
	add(idAddress, "EDIT", tab|0x00800080) // BORDER | AUTOHSCROLL
	add(idLabelCode, "STATIC", noPrefix)
	add(idCode, "EDIT", tab|0x008000A0) // and PASSWORD
	for i := range maxStep * 3 {
		add(idSteps+i, "STATIC", noPrefix)
	}
	add(idRoute, "STATIC", noPrefix)
	add(btnDetails, "BUTTON", tab|owner)
	add(idNetworks, "STATIC", noPrefix)
	for _, id := range []int{btnLeaks, idLeaksNote, btnKill, idKillNote} {
		if id == btnLeaks || id == btnKill {
			add(id, "BUTTON", tab|owner)
		} else {
			add(id, "STATIC", noPrefix)
		}
	}
	for _, id := range []int{btnExtra, btnSecond, btnMain} {
		add(id, "BUTTON", tab|owner)
	}
	for id, limit := range map[int]uintptr{idAddress: 2000, idCode: 4000} {
		sendMessage(w.item[id], 0xC5, limit, 0) // EM_SETLIMITTEXT
	}
	w.makeFonts()
	w.dress()
	setupOf[hwnd] = w
	return w
}

// dress gives the title bar the window's colours.
func (w *setupWindow) dress() { paintTitle(w.hwnd, w.scheme) }

// setScheme changes the colours while the window is open.
func (w *setupWindow) setScheme(scheme string) {
	chosen := webwindow.NormalizeScheme(scheme)
	if chosen == w.scheme {
		return
	}
	w.scheme = chosen
	old := w.colours
	w.colours = readPalette(chosen)
	old.free()
	w.dress()
	call(user32, "InvalidateRect", w.hwnd, 0, 1)
}

func (w *setupWindow) close() {
	delete(setupOf, w.hwnd)
	destroyWindow.Call(w.hwnd)
	for _, f := range w.fonts {
		call(gdi32, "DeleteObject", f)
	}
	w.colours.free()
}

// show puts a view in the window: words first, then places and the size.
func (w *setupWindow) show(v setupView) {
	fresh := w.first || v.Heading != w.view.Heading || v.Main != w.view.Main || v.Fields != w.view.Fields || v.Default != w.view.Default
	w.view = v
	w.layout()
	if fresh {
		focus := v.Default
		if v.Fields {
			focus = idAddress
			if w.typed(idAddress) != "" {
				focus = idCode
			}
		}
		w.last = w.item[focus]
		call(user32, "SetFocus", w.last)
	}
	if w.first {
		w.first = false
		w.toFront()
	}
}

func (w *setupWindow) set(id int, text string) {
	if w.texts[id] == text {
		return
	}
	w.texts[id] = text
	setItemText(w.hwnd, id, text)
}

// forget empties the code field: a code works once and a token is saved elsewhere.
func (w *setupWindow) forget() { setItemText(w.hwnd, idCode, "") }

func (w *setupWindow) typed(id int) string {
	buf := make([]uint16, 4096)
	getDlgItemText.Call(w.hwnd, uintptr(id), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	return UTF16Text(buf)
}

// measure gives the size of a text, broken at width.
func (w *setupWindow) measure(text string, font uintptr, width int) (cx, cy int) {
	dc := call(user32, "GetDC", w.hwnd)
	defer call(user32, "ReleaseDC", w.hwnd, dc)
	old := call(gdi32, "SelectObject", dc, font)
	defer call(gdi32, "SelectObject", dc, old)
	r := rect{Right: int32(width)}
	p := ptr(text)
	call(user32, "DrawTextW", dc, uintptr(unsafe.Pointer(p)), ^uintptr(0), uintptr(unsafe.Pointer(&r)), 0xC10) // CALCRECT | WORDBREAK | NOPREFIX
	runtime.KeepAlive(p)
	return int(r.Right), int(r.Bottom)
}

func (w *setupWindow) layout() {
	v, px := w.view, w.px
	margin, width := px(22), px(480)
	inner, y := width-2*margin, px(18)
	used := map[int]bool{}
	place := func(id, x, y, cx, cy int) {
		used[id] = true
		call(user32, "MoveWindow", w.item[id], uintptr(x), uintptr(y), uintptr(cx), uintptr(cy), 1)
	}
	line := func(id int, text string, gap int) {
		if text == "" {
			return
		}
		font := w.fonts[0]
		if id == idHeading {
			font = w.fonts[1]
		}
		_, cy := w.measure(text, font, inner)
		w.set(id, text)
		place(id, margin, y, inner, cy+px(1))
		y += cy + px(gap)
	}
	line(idHeading, v.Heading, 10)
	line(idProblem, v.Problem, 10)
	line(idText, v.Text, 14)
	if v.Fields {
		_, cy := w.measure("Ag", w.fonts[0], inner)
		line(idLabelAddress, "Server address, like https://10.8.0.1:8090", 4)
		place(idAddress, margin, y, inner, cy+px(8))
		y += cy + px(18)
		line(idLabelCode, "One-time code or app token", 4)
		place(idCode, margin, y, inner, cy+px(8))
		y += cy + px(22)
	}
	for i, s := range v.Steps[:min(len(v.Steps), maxStep)] {
		_, cy := w.measure("Ag", w.fonts[0], inner)
		word, mark := px(80), px(24)
		for k, text := range []string{s.State.Mark(), s.Text, s.State.Word()} {
			id := idSteps + i*3 + k
			w.set(id, text)
			switch k {
			case 0:
				place(id, margin, y, mark, cy)
			case 1:
				place(id, margin+mark, y, inner-mark-word, cy)
			case 2:
				place(id, margin+inner-word, y, word, cy)
			}
		}
		y += cy + px(7)
	}
	if len(v.Steps) > 0 {
		y += px(9)
	}
	_, cy := w.measure("Ag", w.fonts[0], inner)
	high := cy + px(14)
	button := func(id int, text string) int {
		cx, _ := w.measure(text, w.fonts[0], inner)
		w.set(id, text)
		return max(cx+px(30), px(92))
	}
	if v.Route != "" {
		cx := button(btnDetails, v.Details)
		_, lines := w.measure(v.Route, w.fonts[0], inner-cx-px(12))
		w.set(idRoute, v.Route)
		row := max(lines, high)
		place(idRoute, margin, y+(row-lines)/2, inner-cx-px(12), lines+px(1))
		place(btnDetails, margin+inner-cx, y+(row-high)/2, cx, high)
		y += row + px(8)
		line(idNetworks, v.Networks, 8)
	}
	for _, s := range v.Switches {
		text, note := s.Text+": off", idLeaksNote
		if s.On {
			text = s.Text + ": on"
		}
		if s.ID == btnKill {
			note = idKillNote
		}
		cx, _ := w.measure(text, w.fonts[0], inner)
		w.set(s.ID, text)
		place(s.ID, margin, y, cx+px(60), cy+px(8))
		y += cy + px(10)
		_, lines := w.measure(s.Note, w.fonts[0], inner-px(46))
		w.set(note, s.Note)
		place(note, margin+px(46), y, inner-px(46), lines+px(1))
		y += lines + px(12)
	}
	y += px(10)
	if v.Extra != "" {
		place(btnExtra, margin, y, button(btnExtra, v.Extra), high)
	}
	x := width - margin
	for _, b := range []struct {
		id   int
		text string
		off  bool
	}{{btnMain, v.Main, v.MainOff}, {btnSecond, v.Second, v.SecondOff}} {
		if b.text == "" {
			continue
		}
		cx := button(b.id, b.text)
		x -= cx
		place(b.id, x, y, cx, high)
		x -= px(8)
		on := uintptr(1)
		if b.off {
			on = 0
		}
		call(user32, "EnableWindow", w.item[b.id], on)
	}
	y += high + px(18)
	for id, h := range w.item {
		how := uintptr(0)
		if used[id] {
			how = 8 // without touching the keyboard focus
		}
		call(user32, "ShowWindow", h, how)
	}

	// The window is as high as its text. It grows downwards and stays on the screen.
	outer := rect{Right: int32(width), Bottom: int32(y)}
	if call(user32, "AdjustWindowRectExForDpi", uintptr(unsafe.Pointer(&outer)), setupStyle, 0, setupExStyle, uintptr(w.dpi)) == 0 {
		call(user32, "AdjustWindowRectEx", uintptr(unsafe.Pointer(&outer)), setupStyle, 0, setupExStyle)
	}
	cx, cyOut := outer.Right-outer.Left, outer.Bottom-outer.Top
	var now rect
	call(user32, "GetWindowRect", w.hwnd, uintptr(unsafe.Pointer(&now)))
	left, top := now.Left, now.Top
	info := struct {
		Size          uint32
		Monitor, Work rect
		Flags         uint32
	}{}
	info.Size = uint32(unsafe.Sizeof(info))
	if call(user32, "GetMonitorInfoW", call(user32, "MonitorFromWindow", w.hwnd, 2), uintptr(unsafe.Pointer(&info))) != 0 {
		if w.first {
			left, top = (info.Work.Left+info.Work.Right-cx)/2, info.Work.Top+(info.Work.Bottom-info.Work.Top-cyOut)/3
		}
		left = max(min(left, info.Work.Right-cx), info.Work.Left)
		top = max(min(top, info.Work.Bottom-cyOut), info.Work.Top)
	}
	const noZOrder, noActivate = 4, 0x10
	call(user32, "SetWindowPos", w.hwnd, 0, uintptr(left), uintptr(top), uintptr(cx), uintptr(cyOut), noZOrder|noActivate)
	call(user32, "RedrawWindow", w.hwnd, 0, 0, 1|4|0x80) // INVALIDATE | ERASE | ALLCHILDREN
}

// toFront brings the window to the front. When Windows does not allow that, its taskbar button
// flashes until the person looks.
func (w *setupWindow) toFront() {
	how := uintptr(5)
	if call(user32, "IsIconic", w.hwnd) != 0 {
		how = 9
	}
	call(user32, "ShowWindow", w.hwnd, how)
	const stay = 1 | 2 | 0x10 // NOSIZE | NOMOVE | NOACTIVATE
	top := ^uintptr(0)        // above every other window, and then an ordinary one again
	call(user32, "SetWindowPos", w.hwnd, top, 0, 0, 0, 0, stay)
	call(user32, "SetWindowPos", w.hwnd, top-1, 0, 0, 0, 0, stay)
	setForeground.Call(w.hwnd)
	if call(user32, "GetForegroundWindow") == w.hwnd {
		return
	}
	flash := struct {
		Size         uint32
		Hwnd         uintptr
		Flags, Count uint32
		Timeout      uint32
	}{Hwnd: w.hwnd, Flags: 0xF} // title and taskbar, until it is in front
	flash.Size = uint32(unsafe.Sizeof(flash))
	call(user32, "FlashWindowEx", uintptr(unsafe.Pointer(&flash)))
}

// takes gives the window its Tab, Enter and Esc. true: the message is dealt with.
func (w *setupWindow) takes(msg *winMsg) bool {
	return call(user32, "IsDialogMessageW", w.hwnd, uintptr(unsafe.Pointer(msg))) != 0
}

type drawItem struct {
	Type, ID, Item, Action, State uint32
	Hwnd, DC                      uintptr
	Rect                          rect
	Data                          uintptr
}

// drawSwitch draws a switch with its words, which also say on or off for a screen reader.
func (w *setupWindow) drawSwitch(d *drawItem, on bool) {
	const focused, noFocus = 0x10, 0x200
	p, r := &w.colours, d.Rect
	call(user32, "FillRect", d.DC, uintptr(unsafe.Pointer(&r)), p.brush)
	fill, line, knob := p.back, p.muted, p.muted
	if on {
		fill, line, knob = p.accent, p.accent, p.onAccent
	}
	shape := func(name string, colour, edge uint32, args ...uintptr) {
		brush, pen := call(gdi32, "CreateSolidBrush", uintptr(colour)), call(gdi32, "CreatePen", 0, uintptr(w.px(1)), uintptr(edge))
		oldBrush, oldPen := call(gdi32, "SelectObject", d.DC, brush), call(gdi32, "SelectObject", d.DC, pen)
		call(gdi32, name, append([]uintptr{d.DC}, args...)...)
		call(gdi32, "SelectObject", d.DC, oldBrush)
		call(gdi32, "SelectObject", d.DC, oldPen)
		call(gdi32, "DeleteObject", brush)
		call(gdi32, "DeleteObject", pen)
	}
	wide, high, gap := int32(w.px(34)), int32(w.px(18)), int32(w.px(4))
	left, top := r.Left+int32(w.px(2)), (r.Top+r.Bottom-high)/2
	shape("RoundRect", fill, line, uintptr(left), uintptr(top), uintptr(left+wide), uintptr(top+high), uintptr(high), uintptr(high))
	size, x := high-2*gap, left+gap
	if on {
		x = left + wide - gap - size
	}
	shape("Ellipse", knob, knob, uintptr(x), uintptr(top+gap), uintptr(x+size), uintptr(top+gap+size))
	oldFont := call(gdi32, "SelectObject", d.DC, w.fonts[0])
	call(gdi32, "SetBkMode", d.DC, 1)
	call(gdi32, "SetTextColor", d.DC, uintptr(p.text))
	words := r
	words.Left = left + wide + int32(w.px(10))
	label := ptr(w.texts[int(d.ID)])
	call(user32, "DrawTextW", d.DC, uintptr(unsafe.Pointer(label)), ^uintptr(0), uintptr(unsafe.Pointer(&words)), 0x824) // one line, in the middle of the height
	runtime.KeepAlive(label)
	if d.State&focused != 0 && d.State&noFocus == 0 {
		call(user32, "DrawFocusRect", d.DC, uintptr(unsafe.Pointer(&r)))
	}
	call(gdi32, "SelectObject", d.DC, oldFont)
}

func (w *setupWindow) drawButton(d *drawItem) {
	for _, s := range w.view.Switches {
		if s.ID == int(d.ID) {
			w.drawSwitch(d, s.On)
			return
		}
	}
	const pressed, off, focused, noFocus = 1, 4, 0x10, 0x200
	p := &w.colours
	fill, text, line := p.field, p.text, p.line
	if int(d.ID) == w.view.Default && d.State&off == 0 {
		fill, text, line = p.accent, p.onAccent, p.accent
	}
	if d.State&off != 0 {
		text = p.muted
	}
	if d.State&pressed != 0 {
		line = p.text
	}
	brush, pen := call(gdi32, "CreateSolidBrush", uintptr(fill)), call(gdi32, "CreatePen", 0, uintptr(w.px(1)), uintptr(line))
	r := d.Rect
	call(user32, "FillRect", d.DC, uintptr(unsafe.Pointer(&r)), p.brush)
	oldBrush, oldPen := call(gdi32, "SelectObject", d.DC, brush), call(gdi32, "SelectObject", d.DC, pen)
	round := uintptr(w.px(6))
	call(gdi32, "RoundRect", d.DC, uintptr(r.Left), uintptr(r.Top), uintptr(r.Right), uintptr(r.Bottom), round, round)
	call(gdi32, "SelectObject", d.DC, oldBrush)
	call(gdi32, "SelectObject", d.DC, oldPen)
	call(gdi32, "DeleteObject", brush)
	call(gdi32, "DeleteObject", pen)
	oldFont := call(gdi32, "SelectObject", d.DC, w.fonts[0])
	call(gdi32, "SetBkMode", d.DC, 1)
	call(gdi32, "SetTextColor", d.DC, uintptr(text))
	label := ptr(w.texts[int(d.ID)])
	call(user32, "DrawTextW", d.DC, uintptr(unsafe.Pointer(label)), ^uintptr(0), uintptr(unsafe.Pointer(&r)), 0x825) // centred, one line, NOPREFIX
	runtime.KeepAlive(label)
	if d.State&focused != 0 && d.State&noFocus == 0 {
		in := int32(w.px(3))
		r = rect{r.Left + in, r.Top + in, r.Right - in, r.Bottom - in}
		call(user32, "DrawFocusRect", d.DC, uintptr(unsafe.Pointer(&r)))
	}
	call(gdi32, "SelectObject", d.DC, oldFont)
}

// colour is the text colour of one label.
func (w *setupWindow) colour(id int) uint32 {
	p := &w.colours
	switch id {
	case idProblem:
		return p.bad
	case idLeaksNote, idKillNote:
		return p.muted
	}
	if i := id - idSteps; i >= 0 && i/3 < len(w.view.Steps) {
		switch w.view.Steps[i/3].State {
		case stepDone:
			if i%3 == 0 {
				return p.good
			}
		case stepFailed:
			return p.bad
		case stepWaiting:
			return p.muted
		}
	}
	return p.text
}

func setupProc(hwnd uintptr, msg uint32, wparam, lparam uintptr) uintptr {
	defer safe.Recover(appLog, "setup window message")
	const (
		activate        = 0x06
		setFocus        = 0x07
		eraseBackground = 0x14
		settingChange   = 0x1A
		drawItemMsg     = 0x2B
		colourEdit      = 0x133
		colourButton    = 0x135
		colourStatic    = 0x138
		dpiChanged      = 0x2E0
		getDefault      = WM_USER // DM_GETDEFID: IsDialogMessage asks which button Enter presses
	)
	w := setupOf[hwnd]
	if w == nil {
		r, _, _ := defWindowProc.Call(hwnd, uintptr(msg), wparam, lparam)
		return r
	}
	switch msg {
	case WM_COMMAND:
		if id := int(wparam & 0xffff); id >= btnMain && id <= btnKill && wparam>>16 == 0 {
			w.press(id)
		}
		return 0
	case WM_CLOSE: // the X does what Cancel does
		w.press(btnSecond)
		return 0
	case activate: // Windows remembers the control with the keyboard only for real dialogs
		if focus := call(user32, "GetFocus"); wparam&0xffff == 0 && focus != 0 && focus != hwnd && call(user32, "IsChild", hwnd, focus) != 0 {
			w.last = focus
		}
	case setFocus:
		call(user32, "SetFocus", w.last)
		return 0
	case getDefault:
		id := w.view.Default
		focus := call(user32, "GetFocus")
		for _, b := range []int{btnMain, btnSecond, btnExtra, btnDetails, btnLeaks, btnKill} {
			if w.item[b] == focus {
				id = b
			}
		}
		return uintptr(id) | 0x534B<<16
	case eraseBackground:
		var r rect
		call(user32, "GetClientRect", hwnd, uintptr(unsafe.Pointer(&r)))
		call(user32, "FillRect", wparam, uintptr(unsafe.Pointer(&r)), w.colours.brush)
		return 1
	case colourStatic, colourButton, colourEdit:
		back, brush := w.colours.back, w.colours.brush
		if msg == colourEdit {
			back, brush = w.colours.field, w.colours.fieldBrush
		}
		call(gdi32, "SetTextColor", wparam, uintptr(w.colour(int(call(user32, "GetDlgCtrlID", lparam)))))
		call(gdi32, "SetBkColor", wparam, uintptr(back))
		return brush
	case drawItemMsg:
		w.drawButton((*drawItem)(windowsPointer(lparam)))
		return 1
	case dpiChanged:
		w.dpi = int(wparam & 0xffff)
		r := *(*rect)(windowsPointer(lparam))
		call(user32, "SetWindowPos", hwnd, 0, uintptr(r.Left), uintptr(r.Top), uintptr(r.Right-r.Left), uintptr(r.Bottom-r.Top), 4|0x10)
		w.makeFonts()
		w.layout()
		return 0
	case settingChange:
		old := w.colours
		w.colours = readPalette(w.scheme)
		old.free()
		w.dress()
		w.layout()
	}
	r, _, _ := defWindowProc.Call(hwnd, uintptr(msg), wparam, lparam)
	return r
}

// windowsPointer is a pointer Windows gave with a message; it is valid while that message is handled.
func windowsPointer(p uintptr) unsafe.Pointer { return *(*unsafe.Pointer)(unsafe.Pointer(&p)) }

// showSetup only draws the window with made-up data, for pictures. It touches nothing.
func showSetup(state string) {
	m, ok := exampleSetup(state)
	if !ok {
		return
	}
	var w *setupWindow
	w = newSetupWindow(func(button int) {
		if m.Press(button); button == btnDetails {
			w.show(m.View())
		} else if button == btnSecond {
			postQuit.Call(0)
		}
	}, "")
	if w == nil {
		return
	}
	if m.Kind != moveVPN {
		w.set(idAddress, m.Address)
	}
	w.show(m.View())
	pump(func(msg *winMsg) bool { return w.takes(msg) })
}

// pump runs the message loop until the program quits.
func pump(first func(*winMsg) bool) {
	for {
		var msg winMsg
		r, _, _ := getMessage.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(r) <= 0 {
			return
		}
		if first(&msg) {
			continue
		}
		translateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		dispatchMessage.Call(uintptr(unsafe.Pointer(&msg)))
	}
}
