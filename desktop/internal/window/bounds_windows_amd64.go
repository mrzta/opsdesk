package window

import (
	"unsafe"

	"wintray/internal/webview"
)

// putBounds passes a RECT by value: on x64 a 16-byte structure goes as a pointer to a copy.
func putBounds(ctrl uintptr, r *rect) {
	webview.Vcall(ctrl, webview.CtrlPutBounds, uintptr(unsafe.Pointer(r)))
}
