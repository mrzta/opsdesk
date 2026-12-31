// Command cloudflare-ddns keeps a name at Cloudflare pointing at the machine it runs on, whose address on the internet changes. It is the
// whole program of the image in ddns/: it has nothing to do with the VPN, and runs anywhere. All of it is in internal/ddns.
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/mrzta/opsdesk/internal/ddns"
)

const usage = `usage: cloudflare-ddns [--once | --version]

Keeps the A record of a name at Cloudflare pointing at this machine, and looks again every few minutes.
  --once      look one time: ends with 0 when the name points here now, with 1 when not

Settings, in the environment:
  DDNS_NAME                  the name, like home.example.com; several with commas
  CLOUDFLARE_API_TOKEN_FILE  a file with the API token (template "Edit zone DNS", for your zone only)
  CLOUDFLARE_API_TOKEN       or the token itself
  DDNS_IPV6=1                the AAAA record too
  DDNS_EVERY=5m              how often to look, from 1m to 24h`

var version = "dev" // set when it is built

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	once := false
	switch {
	case len(args) == 0:
	case len(args) == 1 && args[0] == "--once":
		once = true
	case len(args) == 1 && args[0] == "--version":
		fmt.Println(version)
		return 0
	case len(args) == 1 && (args[0] == "--help" || args[0] == "-h"):
		fmt.Println(usage)
		return 0
	default:
		fmt.Fprintln(os.Stderr, usage)
		return 2
	}
	c, err := ddns.FromEnv(os.Getenv, os.ReadFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	log.SetFlags(log.LstdFlags | log.LUTC)
	c.Log = log.Printf
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if once {
		if !ddns.Once(ctx, c) {
			return 1
		}
		return 0
	}
	ddns.Run(ctx, c)
	return 0
}
