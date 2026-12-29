//go:build windows

package setup

import (
	"syscall"
	"unsafe"
)

var (
	kernel32           = syscall.NewLazyDLL("kernel32.dll")
	getFileAttributesW = kernel32.NewProc("GetFileAttributesW")
)

const (
	invalidFileAttributes = ^uint32(0)
	fileAttributeReparse  = 0x400 // FILE_ATTRIBUTE_REPARSE_POINT: symlinks and junctions
)

func isReparsePoint(name string) bool {
	p, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return false
	}
	r, _, _ := getFileAttributesW.Call(uintptr(unsafe.Pointer(p)))
	return uint32(r) != invalidFileAttributes && uint32(r)&fileAttributeReparse != 0
}
