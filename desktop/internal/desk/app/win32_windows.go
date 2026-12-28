//go:build windows

package app

import "golang.org/x/sys/windows"

var (
	user32        = windows.NewLazySystemDLL("user32.dll")
	shell32       = windows.NewLazySystemDLL("shell32.dll")
	getClientRect = user32.NewProc("GetClientRect")
	setTimer      = user32.NewProc("SetTimer")
	killTimer     = user32.NewProc("KillTimer")
	shellExecute  = shell32.NewProc("ShellExecuteW")
)

const (
	timerPendingID = 1
	swShowNormal   = 1
)

type rect struct{ Left, Top, Right, Bottom int32 }
