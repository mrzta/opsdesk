package window

import (
	"unsafe"

	"wintray/internal/webview"
)

// putBounds passes a RECT by value: on ARM64 a 16-byte structure goes in two registers.
func putBounds(ctrl uintptr, r *rect) {
	words := (*[2]uintptr)(unsafe.Pointer(r))
	webview.Vcall(ctrl, webview.CtrlPutBounds, words[0], words[1])
}
