//go:build !windows

package winupd

import "fmt"

func plainCode(code int32) string {
	return fmt.Sprintf("Windows Update failed with code 0x%08X.", uint32(code))
}
