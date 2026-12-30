// Package payload is what the app carries for About: all licences. build.sh puts the app's and
// the driver's in files/ and takes them out again. The programs themselves are in the .msi.
package payload

import (
	"embed"
	"strings"
)

//go:embed files licenses
var content embed.FS

func file(name string) []byte {
	data, _ := content.ReadFile(name)
	return data
}

// Copyright is the app's own copyright line.
func Copyright() string {
	line, _, _ := strings.Cut(string(file("licenses/app.txt")), "\n")
	return strings.TrimSpace(line)
}

// Licenses is the app's licence and those of everything in it, for About.
func Licenses() string {
	var b strings.Builder
	add := func(title string, text []byte) {
		if len(text) > 0 {
			b.WriteString("==== " + title + " ====\n\n" + strings.TrimSpace(string(text)) + "\n\n\n")
		}
	}
	add("This app", file("licenses/app.txt"))
	add("GNU Affero General Public License, for this app", file("files/app-license.txt")) // the repository's LICENSE, put there by build.sh
	add("wireguard.dll, the WireGuard driver library (unchanged, signed by WireGuard LLC)", file("files/driver-license.txt"))
	add("golang.zx2c4.com/wireguard/windows (its firewall rules also as a changed copy) and golang.zx2c4.com/wireguard", file("licenses/wireguard.txt"))
	add("Go, golang.org/x/sys, golang.org/x/crypto and golang.org/x/text", file("licenses/go.txt"))
	add("The Windows App SDK with WinUI 3 (what the window is drawn with, unchanged, signed by Microsoft)", file("licenses/winui.txt"))
	add(".NET (what the window runs on)", file("licenses/dotnet.txt"))
	b.WriteString("\"WireGuard\" is a registered trademark of Jason A. Donenfeld.\n")
	return strings.ReplaceAll(b.String(), "\n", "\r\n")
}
