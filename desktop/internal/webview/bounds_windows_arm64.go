package webview

import (
	"runtime"
	"unsafe"
)

type rect struct {
	Left, Top, Right, Bottom int32
}

// PutBounds calls ICoreWebView2Controller::put_Bounds(RECT) using the arm64 Windows ABI
// (a 16-byte struct passed in two registers).
func PutBounds(ctrl uintptr, left, top, right, bottom int32) {
	b := rect{Left: left, Top: top, Right: right, Bottom: bottom}
	words := (*[2]uintptr)(unsafe.Pointer(&b))
	Vcall(ctrl, CtrlPutBounds, words[0], words[1])
	runtime.KeepAlive(&b)
}
