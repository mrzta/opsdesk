//go:build windows

package winupd

import (
	"fmt"
	"strings"
	"syscall"
	"unsafe"
)

// plainCode turns Windows' HRESULT into the message Windows itself gives, with the code.
func plainCode(code int32) string {
	const (
		formatMessageFromSystem = 0x00001000
		formatMessageIgnore     = 0x00000200
	)
	var buf [512]uint16
	n, _, _ := formatMessage.Call(
		formatMessageFromSystem|formatMessageIgnore,
		0,
		uintptr(uint32(code)),
		0,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		0,
	)
	text := ""
	if n > 0 {
		text = strings.TrimSpace(syscall.UTF16ToString(buf[:n]))
		text = strings.TrimRight(text, ".")
	}
	if text == "" {
		return fmt.Sprintf("Windows Update failed with code 0x%08X.", uint32(code))
	}
	return fmt.Sprintf("Windows Update failed with code 0x%08X: %s.", uint32(code), text)
}
