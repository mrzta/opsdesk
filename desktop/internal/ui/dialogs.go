//go:build windows

package ui

import (
	"runtime"
	"syscall"
	"unsafe"
)

const (
	dlgPromptID   = 104
	dlgChoiceBase = 200
)

type dialogTemplate struct {
	bytes []byte
}

func (b *dialogTemplate) align() {
	for len(b.bytes)%4 != 0 {
		b.bytes = append(b.bytes, 0)
	}
}

func (b *dialogTemplate) putWord(v uint16) {
	b.bytes = append(b.bytes, byte(v), byte(v>>8))
}

func (b *dialogTemplate) putDWord(v uint32) {
	b.bytes = append(b.bytes, byte(v), byte(v>>8), byte(v>>16), byte(v>>24))
}

func (b *dialogTemplate) putString(s string) {
	for _, v := range syscall.StringToUTF16(s) {
		b.putWord(v)
	}
}

type dialogBuilder struct {
	dialogTemplate
	items uint16
}

func newDialogBuilder(title string, width, height uint16) *dialogBuilder {
	b := &dialogBuilder{}
	b.putDWord(0x80C800C0) // WS_POPUP|WS_CAPTION|WS_SYSMENU|DS_MODALFRAME|DS_SETFONT
	b.putDWord(0)
	b.putWord(0) // item count, patched in finish
	b.putWord(20)
	b.putWord(20)
	b.putWord(width)
	b.putWord(height)
	b.putWord(0) // menu
	b.putWord(0) // class
	b.putString(title)
	b.putWord(9)
	b.putString("Segoe UI")
	b.align()
	return b
}

func (b *dialogBuilder) addItem(style uint32, x, y, cx, cy, id uint16, class uint16, text string) {
	b.align()
	b.putDWord(style)
	b.putDWord(0)
	b.putWord(x)
	b.putWord(y)
	b.putWord(cx)
	b.putWord(cy)
	b.putWord(id)
	b.putWord(0xFFFF)
	b.putWord(class)
	b.putString(text)
	b.putWord(0) // no creation data
	b.items++
}

func (b *dialogBuilder) static(id uint16, x, y, cx, cy uint16, text string) {
	b.addItem(0x50020000, x, y, cx, cy, id, 0x0082, text)
}

func (b *dialogBuilder) button(id, x, y, cx, cy uint16, isDefault bool, text string) {
	style := uint32(0x50010000) // WS_CHILD|WS_VISIBLE|WS_TABSTOP|BS_PUSHBUTTON
	if isDefault {
		style |= 1 // BS_DEFPUSHBUTTON
	}
	b.addItem(style, x, y, cx, cy, id, 0x0080, text)
}

func (b *dialogBuilder) finish() []uint16 {
	b.bytes[8] = byte(b.items)
	b.bytes[9] = byte(b.items >> 8)
	out := make([]uint16, 0, len(b.bytes)/2)
	for i := 0; i+1 < len(b.bytes); i += 2 {
		out = append(out, uint16(b.bytes[i])|uint16(b.bytes[i+1])<<8)
	}
	return out
}

func makeChoiceTemplate(title, message string, buttons []string) []uint16 {
	const (
		width   = 320
		height  = 104
		btnW    = 78
		btnGap  = 8
		btnTop  = 76
		choice0 = 200
	)
	b := newDialogBuilder(title, width, height)
	b.static(dlgPromptID, 12, 10, width-24, 60, message)
	if len(buttons) > 3 {
		buttons = buttons[:3]
	}
	total := len(buttons)*btnW + (len(buttons)-1)*btnGap
	x := width - 12 - total
	if x < 12 {
		x = 12
	}
	for i, label := range buttons {
		b.button(uint16(choice0+i), uint16(x+i*(btnW+btnGap)), btnTop, btnW, 16, i == 0, label)
	}
	return b.finish()
}

func dialogProcCallback() uintptr { return syscall.NewCallback(dialogProc) }

var dialogProcFn = dialogProcCallback()

func dialogProc(hwnd uintptr, msg uint32, wparam, lparam uintptr) uintptr {
	switch msg {
	case WM_INITDIALOG:
		return 1
	case WM_COMMAND:
		id := uint16(wparam & 0xffff)
		if id == IDOK || id == IDCANCEL || id >= dlgChoiceBase && id < dlgChoiceBase+4 {
			endDialog.Call(hwnd, uintptr(id))
			return 1
		}
	}
	return 0
}

func runDialog(template []uint16) uintptr {
	modal.Add(1)
	defer modal.Add(-1)
	instance, _, _ := getModuleHandle.Call(0)
	var tmpl []uint16 = template
	r, _, _ := dialogBox.Call(
		instance,
		uintptr(unsafe.Pointer(&tmpl[0])),
		0,
		dialogProcFn,
		0,
	)
	runtime.KeepAlive(tmpl)
	return r
}

// choiceDialog shows one small dialog with buttons and returns the chosen index,
// or -1 for Cancel, Escape or the close box.
func choiceDialog(title, message string, buttons ...string) int {
	tmpl := makeChoiceTemplate(title, message, buttons)
	r := runDialog(tmpl)
	if r >= dlgChoiceBase && int(r) < dlgChoiceBase+len(buttons) {
		return int(r) - dlgChoiceBase
	}
	return -1
}
