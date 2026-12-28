package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"

	"github.com/mrzta/opsdesk/internal/actionlog"
	"github.com/mrzta/opsdesk/internal/apptokens"
	"github.com/mrzta/opsdesk/internal/auth"
	"github.com/mrzta/opsdesk/internal/config"
	"github.com/mrzta/opsdesk/internal/core"
)

// showTyping turns the terminal's echo on or off; without a terminal it does nothing.
func showTyping(on bool) {
	mode := "-echo"
	if on {
		mode = "echo"
	}
	cmd := exec.Command("stty", mode) //nolint:gosec // one of two words
	cmd.Stdin = os.Stdin
	_ = cmd.Run()
}

func runSetPassword(cfg config.Config, args []string, in io.Reader, out, errOut io.Writer) int {
	hasFlag := func(flag string) bool {
		for _, a := range args {
			if a == flag {
				return true
			}
		}
		return false
	}
	actLog := &actionlog.Logger{Path: cfg.ActionLog}
	accounts := auth.NewAccountStore(cfg.AdminFile())
	sessions := auth.NewSessionStore(cfg.SessionsFile)
	tokens := apptokens.NewStore(cfg.AppTokensFile())

	if hasFlag("--web-on") {
		if core.TurnOnWebInterface(cfg) {
			if cfg.ActionLog != "" {
				actLog.Record("web_interface_on", "root", "-", "", "ok (command line)")
			}
			fmt.Fprintln(out, "Web interface turned on.")
		} else {
			fmt.Fprintln(out, "The web interface was already on.")
		}
		return 0
	}

	disable2FA := hasFlag("--disable-2fa")
	removePasskeys := hasFlag("--remove-passkeys")
	if disable2FA || removePasskeys {
		admin, _ := accounts.Load(false)
		if admin == nil {
			fmt.Fprintln(errOut, "there is no admin account yet")
			return 1
		}
		if disable2FA {
			had, _ := accounts.DisableTOTP()
			if cfg.ActionLog != "" {
				actLog.Record("2fa_disable", "root", "-", "", "ok (command line)")
			}
			if had {
				fmt.Fprintln(out, "Two-factor sign-in turned off.")
			} else {
				fmt.Fprintln(out, "Two-factor sign-in was not on.")
			}
		}
		if removePasskeys {
			n, _ := accounts.RemoveAllPasskeys()
			if cfg.ActionLog != "" {
				actLog.Record("passkey_remove", "root", "-", "", "ok (command line)",
					actionlog.Field{Key: "count", Value: fmt.Sprintf("%d", n)})
			}
			suffix := "s"
			if n == 1 {
				suffix = ""
			}
			fmt.Fprintf(out, "Removed %d passkey%s.\n", n, suffix)
		}
		_, _ = sessions.EndAll()
		fmt.Fprintln(out, "All signed-in browsers were signed out.")
		return 0
	}

	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			fmt.Fprintln(errOut, "unknown option. Use --disable-2fa, --remove-passkeys, --web-on or a username")
			return 1
		}
	}

	admin, _ := accounts.Load(false)
	user := "admin"
	if admin != nil {
		if u, ok := admin["user"].(string); ok && u != "" {
			user = u
		}
	}
	if len(args) > 0 {
		user = args[0]
	}
	if admin != nil {
		oldUser, _ := admin["user"].(string)
		hasTOTP := false
		if t, ok := admin["totp"].(map[string]any); ok && len(t) > 0 {
			hasTOTP = true
		}
		hasPK := false
		if pk, ok := admin["passkeys"].([]any); ok && len(pk) > 0 {
			hasPK = true
		}
		if user != oldUser && (hasTOTP || hasPK) {
			fmt.Fprintf(out, "This renames '%s' to '%s' and removes its two-factor sign-in and passkeys.\n", oldUser, user)
		}
	}

	reader := bufio.NewReader(in)
	secret := func(prompt string) string {
		fmt.Fprint(out, prompt)
		showTyping(false)
		defer showTyping(true)
		line, _ := reader.ReadString('\n')
		fmt.Fprintln(out)
		return strings.TrimRight(line, "\r\n")
	}
	pw := secret("New password for " + user + ": ")
	if pw == "" {
		fmt.Fprintln(errOut, "nothing was typed; it needs a terminal: docker exec -it opsdesk opsdesk-vpn-passwd")
		return 1
	}
	confirm := secret("Repeat: ")
	if confirm != pw {
		fmt.Fprintln(errOut, "passwords do not match")
		return 1
	}
	if err := accounts.SetPassword(user, pw); err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	fmt.Fprintf(out, "Password set for '%s'. Existing sessions are now invalid.\n", user)

	if len(tokens.List()) > 0 {
		fmt.Fprint(out, "Revoke all connected apps too? [Y/n]: ")
		ans, _ := reader.ReadString('\n')
		ans = strings.ToLower(strings.TrimSpace(ans))
		if ans != "n" && ans != "no" {
			n := tokens.RevokeAll()
			suffix := "s"
			if n == 1 {
				suffix = ""
			}
			fmt.Fprintf(out, "Revoked %d connected app%s.\n", n, suffix)
		}
	}
	return 0
}
