//go:build windows

package window

import (
	"testing"
	"unsafe"

	"wintray/internal/webview"
)

// The library's callbacks once stopped the program at start. This calls ours as WebView2 does.
func TestHandler(t *testing.T) {
	var a, b uintptr
	h := uintptr(unsafe.Pointer(newHandler(nil, func(x, y uintptr) uintptr { a, b = x, y; return 7 })))
	if r := webview.Vcall(h, 3, 11, 22); r != 7 || a != 11 || b != 22 {
		t.Fatalf("Invoke = %d with %d, %d", r, a, b)
	}
	out := uintptr(1)
	if r := webview.Vcall(h, webview.SlotQueryInterface, 0, uintptr(unsafe.Pointer(&out))); uint32(r) != webview.NoInterface || out != 0 {
		t.Fatalf("QueryInterface = %#x, %d", r, out)
	}
	if webview.Vcall(h, webview.SlotAddRef) != 1 || webview.Vcall(h, webview.SlotRelease) != 1 {
		t.Fatal("AddRef or Release")
	}
}
