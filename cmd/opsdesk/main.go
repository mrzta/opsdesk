// Command opsdesk is the whole server. "opsdesk start" is process 1 of the container and starts the rest.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/mrzta/opsdesk/internal/config"
	"github.com/mrzta/opsdesk/internal/container"
	"github.com/mrzta/opsdesk/internal/ddns"
	"github.com/mrzta/opsdesk/internal/domain"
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
  domain                             where browsers trust this server, or what is wrong
  make-vpn ADDRESS                   for the installer
  set-password [USERNAME]            or --disable-2fa, --remove-passkeys, --web-on
  collect-history                    the work of one minute, now
  ddns [--once]                      keeps this server's name at Cloudflare pointing here (compose.ddns.yaml)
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
	name := "opsdesk"
	if args[0] == "helper" || args[0] == "start" {
		name = "opsdesk.helper"
	}
	logs.Start(name, os.Getenv("OPSDESK_VPN_LOG_LEVEL"))
	if args[0] == "helper" {
		return root.New().Main(args[1:], os.Stdin, os.Stdout, os.Stderr), nil
	}
	if args[0] == "ddns" { // a container of its own, which knows nothing of the server's settings
		return keepName(args[1:])
	}
	cfg, err := config.FromEnv(buildVersion, os.Getenv)
	if err != nil {
		return 2, fmt.Errorf("config error: %w", err)
	}
	switch {
	case args[0] == "start":
		return container.Start(cfg), nil
	case args[0] == "serve":
		return 0, serve(cfg)
	case args[0] == "health":
		return 0, container.Health(root.New(), cfg.AppPort)
	case args[0] == "domain":
		return showDomain(cfg), nil
	case args[0] == "make-vpn" && len(args) == 2:
		return 0, container.MakeVPN(root.New(), args[1])
	case args[0] == "set-password" && os.Geteuid() == 0: // the web interface must be able to read what this writes
		cmd := container.AsWeb(args...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		err := cmd.Run()
		if cmd.ProcessState != nil { // it said itself what is wrong
			return cmd.ProcessState.ExitCode(), nil
		}
		return 0, err
	case args[0] == "set-password":
		return 0, setPassword(cfg, args[1:], os.Stdin, os.Stdout)
	case args[0] == "collect-history":
		found := server.New(cfg, helper.SocketClient{}).Collect(context.Background())
		return 0, json.NewEncoder(os.Stdout).Encode(found)
	case args[0] == "version":
		fmt.Println(cfg.Version)
		return 0, nil
	}
	return 2, errors.New(usage)
}

// keepName runs until it is stopped. --once looks one time: 0 when the name points here now, 1 when not.
func keepName(args []string) (int, error) {
	once := len(args) == 1 && args[0] == "--once"
	if len(args) > 0 && !once {
		return 2, errors.New(usage)
	}
	c, err := ddns.FromEnv(os.Getenv, os.ReadFile)
	if err != nil {
		return 2, err
	}
	c.Log = func(format string, a ...any) {
		if text, warn := strings.CutPrefix(fmt.Sprintf(format, a...), "[warn] "); warn {
			log.Print(text)
		} else {
			logs.Notice("%s", text)
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if once {
		if !ddns.Once(ctx, c) {
			return 1, nil
		}
		return 0, nil
	}
	ddns.Run(ctx, c)
	return 0, nil
}

// showDomain tells the installer how it goes with the certificate for this server's name: 0 with the address, 1 with what is wrong, 3 while it is not known yet.
func showDomain(cfg config.Config) int {
	s := domain.New(cfg.Domain, cfg.Authority, cfg.DomainDir()).State()
	switch {
	case s.URL != "":
		fmt.Println(s.URL)
		return 0
	case s.Problem != "":
		fmt.Println(s.Problem)
		return 1
	}
	return 3
}
