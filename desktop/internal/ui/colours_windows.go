package ui

import (
	"unsafe"

	webwindow "wintray/internal/window"
)

// highContrast says whether the person has chosen their own colours, which then win.
func highContrast() bool {
	type info struct {
		Size, Flags uint32
		Scheme      *uint16
	}
	hc := info{}
	hc.Size = uint32(unsafe.Sizeof(hc))
	call(user32, "SystemParametersInfoW", 0x42, uintptr(hc.Size), uintptr(unsafe.Pointer(&hc)), 0)
	return hc.Flags&1 != 0
}

// paintTitle gives a title bar the scheme's colours. Windows 10 only knows the dark mode (20,
// or 19 before its 2004 release); Windows 11 also takes the colours themselves.
func paintTitle(hwnd uintptr, scheme string) {
	set := func(attribute uintptr, value uint32) {
		call(dwmapi, "DwmSetWindowAttribute", hwnd, attribute, uintptr(unsafe.Pointer(&value)), 4)
	}
	const useDefault = 0xFFFFFFFF
	colours := webwindow.Colours(scheme)
	dark, back, text, line := uint32(1), colours.Back, colours.Text, colours.Line
	if highContrast() {
		dark, back, text, line = 0, useDefault, useDefault, useDefault
	}
	set(19, dark)
	set(20, dark)
	set(34, line) // DWMWA_BORDER_COLOR
	set(35, back) // DWMWA_CAPTION_COLOR
	set(36, text) // DWMWA_TEXT_COLOR
}
