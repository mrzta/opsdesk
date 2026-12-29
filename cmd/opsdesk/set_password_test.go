package main

import (
	"os"
	"strings"
	"testing"

	"github.com/mrzta/opsdesk/internal/auth"
	"github.com/mrzta/opsdesk/internal/config"
)

func TestSetPassword(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Config{State: dir, ActionLog: dir + "/actions.log", Auth: "password"}
	accounts := auth.NewAccountStore(cfg.AdminFile())
	for _, x := range []struct{ args, typed, says string }{
		{"--disable-2fa", "", "there is no admin account yet"},
		{"", "", "nothing was typed"},
		{"", "long password 1\nother\n", "passwords do not match"},
		{"", "short\nshort\n", "at least 10 characters"},
		{"", "long password 1\nlong password 1\n", "Password set for 'admin'."},
		{"--what", "", "unknown option"},
		{"--disable-2fa --remove-passkeys", "", "All signed-in browsers were signed out."},
		{"--web-on", "", "was already on"},
		{"sam", "long password 2\nlong password 2\n", "This renames 'admin' to 'sam'"},
	} {
		var out strings.Builder
		if err := setPassword(cfg, strings.Fields(x.args), strings.NewReader(x.typed), &out); err != nil {
			out.WriteString(err.Error())
		}
		if !strings.Contains(out.String(), x.says) {
			t.Errorf("%q: %s", x.args, out.String())
		}
	}
	admin, _ := accounts.Load()
	log, _ := os.ReadFile(cfg.ActionLog)
	if admin["user"] != "sam" || !strings.Contains(string(log), "user=root ip=- action=2fa_disable result=ok (command line)") {
		t.Errorf("%v\n%s", admin["user"], log)
	}
}
