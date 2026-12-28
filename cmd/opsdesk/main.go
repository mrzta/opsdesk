// Command opsdesk is the whole server. "opsdesk start" is process 1 of the container and starts the rest.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/mrzta/opsdesk/internal/config"
	"github.com/mrzta/opsdesk/internal/container"
	"github.com/mrzta/opsdesk/internal/helper"
	"github.com/mrzta/opsdesk/internal/logs"
	"github.com/mrzta/opsdesk/internal/root"
	"github.com/mrzta/opsdesk/internal/server"
)

const usage = `usage: opsdesk COMMAND
  start                              the container, as root: everything
  serve                              the web interface
  helper COMMAND                     one command of the root helper
  health                             does the web interface answer?
  first-device make ADDRESS | code   for the installer
  set-password [USERNAME]            or --disable-2fa, --remove-passkeys, --web-on
  collect-history                    the work of one minute, now
  version`

var buildVersion = "unknown" // set when it is built

func main() {
	args := os.Args[1:]
	if filepath.Base(os.Args[0]) == "opsdesk-vpn-passwd" { // the name people know
		args = append([]string{"set-password"}, args...)
	}
	code, err := run(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		code = max(code, 1)
	}
	os.Exit(code)
}

func run(args []string) (code int, err error) {
	if len(args) == 0 {
		return 2, errors.New(usage)
	}
	level := os.Getenv("OPSDESK_VPN_LOG_LEVEL")
	if args[0] == "helper" {
		logs.StartHelper(config.DefaultSystemLog, level)
		return root.New().Main(args[1:], os.Stdin, os.Stdout, os.Stderr), nil
	}
	cfg, err := config.FromEnv(buildVersion, os.LookupEnv)
	if err != nil {
		return 2, fmt.Errorf("config error: %w", err)
	}
	switch {
	case args[0] == "start":
		logs.StartHelper(config.DefaultSystemLog, level)
		return container.Start(cfg), nil
	case args[0] == "serve":
		return 0, serve(cfg, level)
	case args[0] == "health":
		return 0, container.Health(root.New(), cfg.AppPort)
	case args[0] == "first-device" && len(args) == 3 && args[1] == "make":
		return 0, container.MakeFirstDevice(root.New(), args[2])
	case args[0] == "first-device" && len(args) == 2 && args[1] == "code":
		text, err := container.FirstDeviceCode(root.New(), cfg.AppPort)
		if err == nil {
			fmt.Println(text)
		}
		return 0, err
	case args[0] == "set-password" && os.Geteuid() == 0: // the web interface must be able to read what this writes
		cmd := container.AsWeb(args...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		err := cmd.Run()
		if cmd.ProcessState != nil { // it said itself what is wrong
			return cmd.ProcessState.ExitCode(), nil
		}
		return 0, err
	case args[0] == "set-password":
		return runSetPassword(cfg, args[1:], os.Stdin, os.Stdout, os.Stderr), nil
	case args[0] == "collect-history":
		defer logs.Start(nil, cfg.Version, level)()
		found := server.New(cfg, helper.NewSocketClient(cfg.HelperSocket)).Collect(context.Background())
		return 0, json.NewEncoder(os.Stdout).Encode(found)
	case args[0] == "version":
		fmt.Println(cfg.Version)
		return 0, nil
	}
	return 2, errors.New(usage)
}
