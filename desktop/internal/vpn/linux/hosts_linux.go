package linux

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"

	"wintray/internal/vpn/wire"
)

// The names of the person's other devices are in the system's own list while the VPN is wanted, so nobody has to be asked for them.

const (
	hostsBegin = "# OpsDesk VPN: your devices. This part goes when the VPN disconnects."
	hostsEnd   = "# OpsDesk VPN: end"
	hostsMost  = 4 << 20
)

var hostsFile = "/etc/hosts"

// self is what this PC is called: no other device gets that word for itself here.
var self = func() string { name, _ := os.Hostname(); return wire.Self(name) }()

// withNames is the file with these names in our part of it, or without that part. The rest stays as it is.
func withNames(old string, names map[string]string) (string, error) {
	var rest strings.Builder
	inside, open := false, false
	var held strings.Builder
	for line := range strings.Lines(old) {
		switch text := strings.TrimRight(line, "\r\n"); {
		case text == hostsBegin:
			inside, open = true, true
			held.Reset()
		case text == hostsEnd && inside:
			inside = false
		case inside:
			held.WriteString(line)
		default:
			rest.WriteString(line)
		}
	}
	if inside && open { // somebody cut our part: what is in it could be theirs
		return "", errors.New("the list of names has a part of this app without an end")
	}
	out := rest.String()
	if len(names) == 0 {
		return out, nil
	}
	if out != "" && !strings.HasSuffix(out, "\n") {
		out += "\n"
	}
	out += hostsBegin + "\n"
	for _, name := range slices.Sorted(maps.Keys(names)) {
		out += wire.HostsLine(names[name], name, self) + "\n"
	}
	return out + hostsEnd + "\n", nil
}

// Names makes these the names in the list, and no others of ours. The file is written in place: a snap can not put another one there.
func (e *Engine) Names(names map[string]string) error {
	st, err := os.Stat(hostsFile)
	if err != nil || st.Size() > hostsMost {
		return errors.Join(errors.New("the list of names could not be read"), err)
	}
	old, err := os.ReadFile(hostsFile)
	if err != nil {
		return fmt.Errorf("the list of names could not be read: %w", err)
	}
	text, err := withNames(string(old), names)
	if err != nil || bytes.Equal([]byte(text), old) {
		return err
	}
	f, err := os.OpenFile(hostsFile, os.O_WRONLY, 0)
	if err != nil {
		return fmt.Errorf("the list of names could not be changed: %w", err)
	}
	defer f.Close()
	if _, err := f.WriteAt([]byte(text), 0); err != nil {
		return fmt.Errorf("the list of names could not be written: %w", err)
	}
	return errors.Join(f.Truncate(int64(len(text))), f.Sync())
}
