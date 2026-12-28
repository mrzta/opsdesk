package webview

import (
	"runtime"
	"unsafe"
)

type rect struct {
	Left, Top, Right, Bottom int32
}

// PutBounds calls ICoreWebView2Controller::put_Bounds(RECT) using the amd64 Windows ABI
// (a 16-byte struct passed by hidden pointer).
func PutBounds(ctrl uintptr, left, top, right, bottom int32) {
	b := rect{Left: left, Top: top, Right: right, Bottom: bottom}
	Vcall(ctrl, CtrlPutBounds, uintptr(unsafe.Pointer(&b)))
	runtime.KeepAlive(&b)
}
