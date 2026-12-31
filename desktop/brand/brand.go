// Package brand has the product's names, for files, registry keys and texts. installer/app.wxs has the same ones.
package brand

import "strings"

type names struct {
	Name, Full    string // in menus and texts; in the installer, About and Installed apps
	UpdateID      string
	Tray, Exe     string
	Window        string
	Vault         string
	Folder        string
	Registry      string
	RunValue      string
	Shortcut      string
	Service       string
	ServiceExe    string
	ServiceFolder string
	Adapter, Pipe string
}

var This = names{
	Name: "OpsDesk", Full: "OpsDesk VPN",
	UpdateID: "opsdesk-tray",
	Tray:     "OpsDeskTray", Exe: "OpsDeskTray.exe",
	Window:        "OpsDeskWindow.exe",
	Vault:         "OpsDesk Tray",
	Folder:        "OpsDesk",
	Registry:      "OpsDesk",
	RunValue:      "OpsDeskTray",
	Shortcut:      "OpsDesk",
	Service:       "OpsDeskVPN",
	ServiceExe:    "OpsDeskVPN.exe",
	ServiceFolder: "OpsDesk VPN",
	Adapter:       "OpsDesk VPN", Pipe: "OpsDeskVPN",
}

// Deb is the file name of the package for Debian and Ubuntu of one version: arch is amd64 or arm64.
func (n names) Deb(version, arch string) string {
	return strings.ReplaceAll(n.Full, " ", "-") + "-" + version + "-" + arch + ".deb"
}

// DesktopDeb is the file name of the package with the app with a window, for Ubuntu.
func (n names) DesktopDeb(version, arch string) string {
	return strings.ReplaceAll(n.Full, " ", "-") + "-Desktop-" + version + "-" + arch + ".deb"
}

// MSI is the file name of the installer of one version.
func (n names) MSI(version string) string {
	return strings.ReplaceAll(n.Full, " ", "-") + "-" + version + "-x64.msi"
}
