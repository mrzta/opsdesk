//go:build linux

package ui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"wintray/brand"
	"wintray/internal/core"
	"wintray/internal/update"
	"wintray/internal/vpn/linux"
)

// The package for Debian and Ubuntu keeps itself up to date: once a day the system starts "opsdesk-vpn update" (packaging/deb,
// opsdesk-vpn-update.timer). It reads the list of releases on GitHub, takes the package of a newer one, and installs it only when the
// project's key signed that file for that version: the same key and the same check as the app for Windows (internal/update). Nothing of
// this PC is sent anywhere. A snap is not this: the snap store brings its new versions.

const updateTimer = "opsdesk-vpn-update.timer"

// updates is what an update needs of the PC, apart for a test.
type updates struct {
	new     func(current string) update.Updater
	dir     string                               // only root writes here
	install func(path string) error              // the package system takes the file
	timer   func(args ...string) (string, error) // systemctl
}

func debUpdates() *updates {
	data, _ := linux.Place()
	return &updates{
		new: func(current string) update.Updater {
			u := update.New(current)
			u.File = func(version string) string { return debFile(version, linux.Window) }
			return u
		},
		dir: filepath.Join(filepath.Dir(data), "update"),
		install: func(path string) error {
			// apt and not dpkg: a new version can need a package that is not here yet. It waits for another that installs just now.
			cmd := exec.Command("apt-get", "install", "-y", "-qq", "--no-install-recommends", "-o", "DPkg::Lock::Timeout=300",
				"-o", "Dpkg::Options::=--force-confold", path)
			cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
			if out, err := cmd.CombinedOutput(); err != nil {
				return fmt.Errorf("The new version could not be installed: %.400s", strings.TrimSpace(string(out)))
			}
			return nil
		},
		timer: func(args ...string) (string, error) {
			out, err := exec.Command("systemctl", args...).CombinedOutput()
			return strings.TrimSpace(string(out)), err
		},
	}
}

// debFile is the file of a version for the package that is installed here: the one with the window, when its program is there.
func debFile(version, window string) string {
	if _, err := os.Stat(window); err == nil {
		return brand.This.DesktopDeb(version, runtime.GOARCH)
	}
	return brand.This.Deb(version, runtime.GOARCH)
}

func (c *cli) update(what string) error {
	if c.upd == nil {
		return errors.New("This program does not update itself here: " + linux.Updates() + ".")
	}
	switch what {
	case "on", "off":
		if err := c.needRoot(); err != nil {
			return err
		}
		verb := map[string]string{"on": "enable", "off": "disable"}[what]
		if out, err := c.upd.timer(verb, "--now", "--quiet", updateTimer); err != nil {
			return fmt.Errorf("That did not work: %.200s", out)
		}
		if what == "off" {
			c.say("This program no longer updates itself. A new version comes with: sudo %s update", cliName)
		} else {
			c.say("This program looks for a new version once a day and installs it by itself")
		}
		return nil
	case "":
	default:
		return errors.New("on or off, or nothing to update now.")
	}
	if err := c.needRoot(); err != nil {
		return err
	}
	u := c.upd.new(core.Version)
	if why := u.Off(); why != "" {
		return errors.New("Updates are off: " + why + ".")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	src, err := u.Published(ctx)
	if err != nil {
		return err
	}
	if !u.Newer(src.Version) {
		c.say("This is the newest version, %s%s", core.Version, c.byItself())
		return nil
	}
	update.Clean(c.upd.dir)
	got, err := u.Fetch(ctx, src, c.upd.dir)
	if err != nil {
		return err
	}
	defer os.Remove(got.Path)
	// The package system wants the name of a package. The file is in a folder of root alone, and it was checked there.
	pkg := filepath.Join(c.upd.dir, "opsdesk-vpn.deb")
	if err := os.Rename(got.Path, pkg); err != nil {
		return errors.New("The new version could not be saved.")
	}
	defer os.Remove(pkg)
	if err := os.Chmod(pkg, 0o644); err != nil {
		return errors.New("The new version could not be saved.")
	}
	if err := u.Verify(got.Version, got.Signature, pkg); err != nil {
		return err
	}
	fmt.Fprintf(c.errs, "Installing version %s. The VPN stays on.\n", got.Version)
	if err := c.upd.install(pkg); err != nil {
		return err
	}
	c.say("Version %s is installed, and was %s", got.Version, core.Version)
	return nil
}

// byItself says, after the version, whether somebody has to look for the next one.
func (c *cli) byItself() string {
	out, _ := c.upd.timer("is-enabled", updateTimer)
	switch out {
	case "enabled":
		return ". It looks for a new one once a day"
	case "disabled":
		return ". It does not look for a new one by itself: sudo " + cliName + " update on"
	}
	return ""
}
