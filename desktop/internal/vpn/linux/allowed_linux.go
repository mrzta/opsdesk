package linux

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// Updates says where new versions come from: the window has no updater of its own. A snap from a file has a revision that begins with x.
func Updates() string {
	if rev := os.Getenv("SNAP_REVISION"); rev != "" && !strings.HasPrefix(rev, "x") {
		return "the snap store brings new versions by itself"
	}
	if Packaged() {
		return "" // it has one: the package's
	}
	return "new versions are on the project's page"
}

// Packaged is whether this app came as a package for Debian and Ubuntu, which keeps itself up to date.
func Packaged() bool {
	_, err := os.Stat(UpdateTimer)
	return err == nil && os.Getenv("SNAP") == ""
}

// UpdateNow starts the update of the package, as its timer does once a day. It does not wait: a new version starts this service again.
func UpdateNow() error {
	if out, err := exec.Command("systemctl", "start", "--no-block", "opsdesk-vpn-update.service").CombinedOutput(); err != nil {
		return fmt.Errorf("the update could not be started: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

// UpdateTimer is there when this app came as a package for Debian and Ubuntu: the system starts its update with it. Window is the app
// with a window in such a package; the package for a PC without a screen has none.
const (
	UpdateTimer = "/usr/lib/systemd/system/opsdesk-vpn-update.timer"
	Window      = "/usr/lib/opsdesk-vpn/opsdesk-window"
)

// rights are what the service needs of the snap system. From a file, and from the store until its reviewers allow it, the person gives them once.
var rights = []string{"network-control", "firewall-control"}

// Missing says what the person still has to type before this app may make a VPN, or "".
func Missing() string {
	name := os.Getenv("SNAP_INSTANCE_NAME")
	if name == "" {
		return ""
	}
	var todo []string
	for _, right := range rights {
		var no *exec.ExitError
		if errors.As(exec.Command("snapctl", "is-connected", right).Run(), &no) && no.ExitCode() == 1 { // any other answer is not a no
			todo = append(todo, "sudo snap connect "+name+":"+right)
		}
	}
	if len(todo) == 0 {
		return ""
	}
	return "Ubuntu has to allow this app to make a VPN, once. Open a terminal, type this and press Enter: " + strings.Join(todo, " && ")
}
