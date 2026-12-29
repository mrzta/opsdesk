//go:build windows

package ui

import (
	"embed"
	"runtime"
	"unsafe"
)

//go:embed icons/*.ico
var iconFiles embed.FS

// loadEmbeddedIcon loads the icon straight from memory at the small-icon size.
// Nothing is written to disk.
func loadEmbeddedIcon(name string) uintptr {
	raw, err := iconFiles.ReadFile("icons/" + name + ".ico")
	if err != nil || len(raw) == 0 {
		return 0
	}
	cx, _, _ := getSystemMetrics.Call(SM_CXSMICON)
	cy, _, _ := getSystemMetrics.Call(SM_CYSMICON)
	if cx == 0 {
		cx = 16
	}
	if cy == 0 {
		cy = 16
	}
	data, _, _, ok := SelectIconImage(raw, int(cx))
	if !ok || len(data) == 0 {
		return 0
	}
	icon, _, _ := createIconRes.Call(
		uintptr(unsafe.Pointer(&data[0])),
		uintptr(len(data)),
		1,          // fIcon
		0x00030000, // icon resource version
		cx,
		cy,
		0,
	)
	runtime.KeepAlive(raw)
	runtime.KeepAlive(data)
	return icon
}
