//go:build !windows

package setup

import "os"

func isReparsePoint(name string) bool {
	info, err := os.Lstat(name)
	return err == nil && info.Mode()&os.ModeSymlink != 0
}
