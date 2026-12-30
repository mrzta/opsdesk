package linux

import (
	"errors"
	"os"
	"os/exec"
	"strings"
)

// Updates says where new versions come from: this app has no updater of its own. A snap from a file has a revision that begins with x.
func Updates() string {
	if rev := os.Getenv("SNAP_REVISION"); rev != "" && !strings.HasPrefix(rev, "x") {
		return "the snap store brings new versions by itself"
	}
	return "new versions are on the project's page"
}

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
