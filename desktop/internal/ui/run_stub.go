//go:build !windows && !linux

package ui

import (
	"fmt"

	"wintray/brand"
)

// Run only says where the app works.
func Run() {
	fmt.Println(brand.This.Tray + " is a Windows application")
}
