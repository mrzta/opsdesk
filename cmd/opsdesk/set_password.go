package main

import (
	"bufio"
	"cmp"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"

	"github.com/mrzta/opsdesk/internal/apptokens"
	"github.com/mrzta/opsdesk/internal/config"
	"github.com/mrzta/opsdesk/internal/core"
	"github.com/mrzta/opsdesk/internal/helper"
	"github.com/mrzta/opsdesk/internal/jsonstate"
)

// setPassword is the way back in from the server itself: a new password, or one of three switches.
func setPassword(cfg config.Config, args []string, in io.Reader, out io.Writer) error {
	op := core.NewOpContext(cfg, helper.SocketClient{})
	op.CallerUser, op.CallerIP = "root", "-"
	const done = "ok (command line)"
	admin, err := op.Accounts.Load()
	if err != nil {
		return err
	}
	switched := false
	for _, a := range args {
		switch {
		case a == "--web-on":
			everywhere := core.OpenFromEverywhere(cfg)
			if everywhere {
				op.Log("web_inside_only_off", done)
				fmt.Fprintln(out, "The web interface opens from outside the VPN again.")
			}
			if core.TurnOnWebInterface(cfg) {
				op.Log("web_interface_on", done)
				fmt.Fprintln(out, "Web interface turned on.")
			} else if !everywhere {
				fmt.Fprintln(out, "The web interface was already on.")
			}
			return nil
		case !strings.HasPrefix(a, "-"):
			continue
		case admin == nil:
			return errors.New("there is no admin account yet")
		case a == "--disable-2fa":
			had, err := op.Accounts.DisableTOTP()
			if err != nil {
				return err
			}
			op.Log("2fa_disable", done)
			if had {
				fmt.Fprintln(out, "Two-factor sign-in turned off.")
			} else {
				fmt.Fprintln(out, "Two-factor sign-in was not on.")
			}
		case a == "--remove-passkeys":
			gone, err := op.Accounts.RemovePasskeys("")
			if err != nil {
				return err
			}
			op.Log("passkey_remove", done, core.Field{Key: "count", Value: len(gone)})
			fmt.Fprintf(out, "Removed %d passkeys.\n", len(gone))
		default:
			return errors.New("unknown option. Use --disable-2fa, --remove-passkeys, --web-on or a username")
		}
		switched = true
	}
	if switched {
		if _, err := op.Sessions.EndAll(); err != nil {
			return err
		}
		fmt.Fprintln(out, "All signed-in browsers were signed out.")
		return nil
	}

	before := jsonstate.Text(admin["user"])
	user := cmp.Or(strings.Join(args, " "), before, "admin")
	if before != "" && user != before {
		fmt.Fprintf(out, "This renames '%s' to '%s' and removes its two-factor sign-in and passkeys.\n", before, user)
	}
	lines := bufio.NewReader(in)
	ask := func(question string) string {
		fmt.Fprint(out, question)
		line, _ := lines.ReadString('\n')
		return strings.TrimRight(line, "\r\n")
	}
	secret := func(question string) string {
		terminal("-echo")
		defer terminal("echo")
		defer fmt.Fprintln(out)
		return ask(question)
	}
	password := secret("New password for " + user + ": ")
	if password == "" {
		return errors.New("nothing was typed; it needs a terminal: docker exec -it opsdesk opsdesk-vpn-passwd")
	}
	if secret("Repeat: ") != password {
		return errors.New("passwords do not match")
	}
	if err := op.Accounts.SetPassword(user, password); err != nil {
		return err
	}
	fmt.Fprintf(out, "Password set for '%s'. Existing sessions are now invalid.\n", user)
	if len(op.AppTokens.List()) == 0 || strings.HasPrefix(strings.ToLower(strings.TrimSpace(ask("Revoke all connected apps too? [Y/n]: "))), "n") {
		return nil
	}
	gone, err := op.AppTokens.Revoke(func(apptokens.Token) bool { return true })
	fmt.Fprintf(out, "Revoked %d connected apps.\n", len(gone))
	return err
}

// terminal shows what is typed, or not; without a terminal it does nothing.
func terminal(echo string) {
	cmd := exec.Command("stty", echo) //nolint:gosec // one of two words
	cmd.Stdin = os.Stdin
	_ = cmd.Run()
}
