// Package container is process 1 of the Docker image. It is root: it prepares WireGuard, the firewall and DNS, runs the
// root helper and its timed jobs, and starts the web interface as a user that has no rights at all.
package container

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/mrzta/opsdesk/internal/config"
	"github.com/mrzta/opsdesk/internal/root"
)

const (
	webUser = "opsdesk-vpn"
	webID   = 10001 // its user and its group in the image

	// AtMost is how long everything that runs gets to finish when the container stops. Docker waits for 30 s.
	AtMost = 20 * time.Second
)

type container struct {
	*root.Helper
	cfg       config.Config
	addresses []string // of this server, for its certificate
}

// Start runs the container until it is told to stop or the web interface ends, and returns the exit code.
func Start(cfg config.Config) int {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer cancel()
	c := &container{Helper: root.New(), cfg: cfg}
	bind, err := c.prepare()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	go func() {
		for {
			err := c.Serve()
			log.Printf("ERROR the helper daemon stopped; starting it again: %v", err)
			time.Sleep(time.Second)
		}
	}()
	socket := filepath.Join(c.Run, "opsdesk", "helper.sock")
	for i := 0; i < 50 && !exists(socket); i++ {
		time.Sleep(200 * time.Millisecond)
	}
	if !exists(socket) {
		warn("the helper daemon did not start; the web interface will report it")
	}
	var jobs sync.WaitGroup
	for _, j := range c.jobs() {
		jobs.Go(func() { j.every(ctx) })
	}

	web := AsWeb("serve")
	web.Env = append(os.Environ(), "OPSDESK_VPN_BIND="+strings.Join(bind, " "))
	web.ExtraFiles = c.doors(bind, "443") // from number 3 on
	web.Env = append(web.Env, doorsAre+"="+strconv.Itoa(len(web.ExtraFiles)))
	defer func() {
		for _, f := range web.ExtraFiles {
			f.Close()
		}
	}()
	web.Stdout, web.Stderr = os.Stdout, os.Stderr
	if err := web.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "the web interface did not start:", err)
		return 1
	}
	ended, idle := make(chan struct{}), make(chan struct{})
	go func() { _ = web.Wait(); close(ended) }()
	select {
	case <-ended:
		cancel() // no new job either
	case <-ctx.Done():
		_ = web.Process.Signal(syscall.SIGTERM) // it finishes its requests
	}
	most := time.After(AtMost)
	go func() { jobs.Wait(); close(idle) }()
	<-ended
	select {
	case <-idle:
	case <-most:
	}
	if code := web.ProcessState.ExitCode(); code >= 0 {
		return code
	}
	return 1 // killed
}

// AsWeb is this program once more, as the web interface's user: no root, no capabilities, no new privileges. A flaw
// in the web interface then gives an attacker this user, not the container.
func AsWeb(args ...string) *exec.Cmd {
	self, _ := os.Executable()
	return exec.Command("setpriv", append([]string{ //nolint:gosec // this program
		"--reuid=" + webUser, "--regid=" + webUser, "--clear-groups", "--inh-caps=-all", "--bounding-set=-all", "--no-new-privs", self,
	}, args...)...)
}

// prepare makes everything ready and returns the addresses for the web interface. What only WireGuard or DNS misses is
// a warning: the web interface then says what is wrong.
func (c *container) prepare() (bind []string, err error) {
	err = errors.Join(
		// The root helper ends this process when the container must start again.
		os.WriteFile(filepath.Join(c.Run, "opsdesk.pid"), []byte(strconv.Itoa(os.Getpid())), 0o644), //nolint:gosec // no secret
		folder(c.Etc, 0o700), folder(c.WG, 0o700), folder(c.State, 0o700), folder(c.state("tls"), 0o700),
	)
	if err != nil {
		return nil, err
	}
	hostIP, _, _ := strings.Cut(os.Getenv("OPSDESK_HOST_IP"), "/") // set when the container has its own network
	webIP := os.Getenv("OPSDESK_WEB_IP")
	c.checkRights()
	if c.cfg.Auth == "none" && (c.cfg.Domain != "" || webIP != "127.0.0.1" && webIP != "::1") {
		return nil, errors.New("refusing to start: OPSDESK_VPN_AUTH=none would put the VPN's admin page, with no sign-in, on the network.\n" +
			"  Remove it from .env (the default is a password), or set WEB_IP=127.0.0.1 and no OPSDESK_VPN_DOMAIN to keep the page on this server only.")
	}
	if err := c.masterKey(); err != nil {
		return nil, err
	}
	c.pickTables()
	if url := os.Getenv("OPSDESK_VPN_RESTORE_URL"); url != "" && !exists(c.state("admin.json")) && len(c.Settings()) == 0 {
		c.restore(url)
	}

	bind = c.cfg.BindAddresses
	for i := 0; i < 30 && len(bind) == 0 && lanIP() == ""; i++ {
		time.Sleep(time.Second) // the network can come up after Docker
	}
	server := c.Settings()
	iface := server["INTERFACE"]
	if len(server) > 0 {
		c.startVPN(iface, hostIP != "")
	}
	if len(bind) == 0 { // this machine's own address and the VPN's
		bind = strings.Fields(lanIP() + " " + cardIP(iface))
	}
	if len(bind) == 0 {
		return nil, errors.New("No network address found. Set OPSDESK_VPN_BIND in .env.") //nolint:staticcheck // for a person
	}
	// For the health check and the installer.
	if err := os.WriteFile(bindFile(c.Helper), []byte(strings.Join(bind, " ")+"\n"), 0o644); err != nil { //nolint:gosec // no secret
		return nil, err
	}
	published := os.Getenv("OPSDESK_PUBLISHED_PORT")
	if published == "" {
		published = "51820"
	}
	if hostIP != "" && len(server) > 0 && server["PORT"] != published {
		warn("Docker passes on UDP port %s, but the VPN uses another (PORT=%s). Set VPN_PORT to it in .env and run: docker compose up -d", published, server["PORT"])
	}
	at := bind
	if hostIP != "" {
		at = []string{hostIP}
	}
	if webIP != "" {
		at = []string{webIP}
	}
	c.addresses = append([]string{hostIP, webIP}, bind...)
	return bind, errors.Join(c.certificate(), c.setupLink(at), c.owners())
}

// doorsAre says how many files of the web interface are port 443.
const doorsAre = "OPSDESK_DOORS"

// doors opens port 443 for the name of this server. That takes root, so the web interface gets it when it is open.
func (c *container) doors(hosts []string, port string) (files []*os.File) {
	if c.cfg.Domain == "" {
		return nil
	}
	if c.cfg.AppPort == 443 {
		warn("OPSDESK_VPN_PORT is 443, so nobody gets to this server at %s. Take that line out of .env", c.cfg.Domain)
		return nil
	}
	for _, host := range hosts {
		l, err := Listen(net.JoinHostPort(host, port))
		if err != nil {
			warn("nobody gets to this server at %s over %s, because its port 443 is taken: %v", c.cfg.Domain, host, err)
			continue
		}
		f, err := l.(*net.TCPListener).File()
		if err = errors.Join(err, l.Close()); err != nil { // the file stays open
			warn("port 443: %v", err)
			continue
		}
		files = append(files, f)
	}
	return files
}

// Listen waits for an address that this machine does not have yet: the network can come up later than the container.
func Listen(address string) (net.Listener, error) {
	for end := time.Now().Add(30 * time.Second); ; time.Sleep(500 * time.Millisecond) {
		l, err := net.Listen("tcp", address)
		if !errors.Is(err, syscall.EADDRNOTAVAIL) || time.Now().After(end) {
			return l, err
		}
	}
}

// Doors are those ports in the web interface.
func Doors() (all []net.Listener) {
	number, _ := strconv.Atoi(os.Getenv(doorsAre))
	for i := range min(number, 100) {
		f := os.NewFile(uintptr(3+i), "port 443") //nolint:gosec // a small number
		if f == nil {
			continue
		}
		l, err := net.FileListener(f)
		if err = errors.Join(err, f.Close()); err != nil {
			log.Printf("ERROR port 443: %v", err)
			continue
		}
		all = append(all, l)
	}
	return all
}

// checkRights says plainly what this container was not given, before a command fails for it.
func (c *container) checkRights() {
	for line := range strings.Lines(readText(filepath.Join(c.Proc, "self", "status"))) {
		if mask, ok := strings.CutPrefix(line, "CapEff:"); ok {
			if has, err := strconv.ParseUint(strings.TrimSpace(mask), 16, 64); err == nil && has&(1<<12) == 0 {
				warn("this container lacks the NET_ADMIN capability, so WireGuard and the firewall rules cannot work.\n" +
					"  Add  cap_add: [NET_ADMIN]  to the service in compose.yaml (the files in the repository have it).")
			}
		}
	}
	if strings.TrimSpace(readText(filepath.Join(c.Sys, "net", "ipv4", "ip_forward"))) == "0" {
		warn("IPv4 forwarding is off, so VPN devices cannot reach anything past this server.\n" +
			"  Run on the host:  sysctl -w net.ipv4.ip_forward=1  (compose.yaml sets it for its own network).")
	}
}

// pickTables makes iptables mean the nft or the legacy tables. The kernel has both but only one is in use: the one that
// holds rules already (Docker's, in the host's network), else the one that works.
func (c *container) pickTables() {
	rules := func(kind string) int {
		out, err := exec.Command("iptables-"+kind, "-S").Output() //nolint:gosec // one of two names
		if err != nil {
			return -1
		}
		return strings.Count(string(out), "\n-") - strings.Count(string(out), "\n-P")
	}
	kind, link := "nft", filepath.Join(c.Run, "xtables")
	if rules("legacy") > rules("nft") {
		kind = "legacy"
	}
	if tool, err := exec.LookPath("xtables-" + kind + "-multi"); err == nil {
		_ = os.Remove(link)
		_ = os.Symlink(tool, link)
	}
}

// startVPN puts back what is lost when the container or the server restarts.
func (c *container) startVPN(iface string, ownNetwork bool) {
	// A server moved from the host's network can have rules for Docker's chain, which only exists there.
	if ownNetwork && strings.Contains(readText(filepath.Join(c.WG, iface+".conf")), "DOCKER-USER") {
		if exec.Command("iptables", "-N", "DOCKER-USER").Run() == nil {
			_ = exec.Command("iptables", "-A", "FORWARD", "-j", "DOCKER-USER").Run()
		}
	}
	if err := c.StartWireGuard(); err != nil {
		warn("%v", err)
	}
	// The network card's name changes with a new machine, or between the two kinds of Docker network.
	if _, err := c.do(nil, "server-settle"); err != nil {
		warn("%v", err)
	}
	if _, err := c.do(nil, "net-apply"); err != nil {
		warn("the firewall rules were not applied: %v", err)
	}
	if _, err := c.do(nil, "dns-setup"); err != nil {
		warn("DNS for VPN clients is not running: %v\n"+
			"  Port 53 on the VPN address must be free (stop AdGuard Home, Pi-hole or similar on the host).", err)
	} else {
		fmt.Println("DNS for VPN clients: answering (with ad blocking).")
	}
}

// do runs a command of the root helper. A fault in one must not end the container.
func (c *container) do(in io.Reader, argv ...string) (out []byte, err error) {
	defer func() {
		if p := recover(); p != nil {
			log.Printf("ERROR %s broke off: %v\n%s", argv[0], p, debug.Stack())
			err = fmt.Errorf("%s broke off (see the log)", argv[0])
		}
	}()
	return c.Do(argv, in)
}

// owners gives the web interface its files. Those of the root helper (network rules, DNS, backups, and what versions up
// to 4.3 kept of internal names and certificates) stay root's, and the folders are sticky: the web interface can add files, not replace root's.
func (c *container) owners() error {
	rootsOwn := []string{"network.json", "dns-zone.json", "dns", "dns-settings.json", "acme", "cert-renew.json", "backups", ".moving"}
	found, err := os.ReadDir(c.State)
	for _, f := range found {
		if !slices.Contains(rootsOwn, f.Name()) {
			err = errors.Join(err, filepath.WalkDir(c.state(f.Name()), func(path string, _ fs.DirEntry, err error) error {
				return errors.Join(err, chown(path, webID, webID))
			}))
		}
	}
	for _, dir := range []string{c.State, c.Log} {
		err = errors.Join(err, folder(dir, os.ModeSticky|0o770), chown(dir, 0, webID))
	}
	path := filepath.Join(c.Log, "actions.log")
	f, e := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o660)
	if e == nil {
		e = f.Close()
	}
	return errors.Join(err, e, chown(path, 0, webID), os.Chmod(path, 0o660))
}

var chown = os.Lchown // never through a link; a test notes the owners instead

// folder makes one, or gives the one that is there this mode.
func folder(path string, mode fs.FileMode) error {
	return errors.Join(os.MkdirAll(path, mode), os.Chmod(path, mode))
}

func (c *container) state(name string) string { return filepath.Join(c.State, name) }

func bindFile(h *root.Helper) string { return filepath.Join(h.Run, "opsdesk.bind") }

// bound is the addresses of the web interface, the VPN's last.
func bound(h *root.Helper) ([]string, error) {
	if list := strings.Fields(readText(bindFile(h))); len(list) > 0 {
		return list, nil
	}
	return nil, errors.New("the container is still starting")
}

func exists(path string) bool     { _, err := os.Stat(path); return err == nil }
func readText(path string) string { data, _ := os.ReadFile(path); return string(data) }

func warn(format string, args ...any) { fmt.Fprintf(os.Stderr, "warning: "+format+"\n", args...) }

// lanIP is the address this machine uses for the internet, or "". Nothing is sent.
func lanIP() string {
	conn, err := net.Dial("udp4", "1.1.1.1:53")
	if err != nil {
		return ""
	}
	defer conn.Close()
	return conn.LocalAddr().(*net.UDPAddr).IP.String()
}

// cardIP is the IPv4 address of a network interface, or "".
func cardIP(name string) string {
	card, err := net.InterfaceByName(name)
	if err != nil {
		return ""
	}
	list, _ := card.Addrs()
	for _, a := range list {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil {
			return n.IP.String()
		}
	}
	return ""
}

var notInName = regexp.MustCompile(`[^A-Za-z0-9._-]`)

func hostName() string { name, _ := os.Hostname(); return notInName.ReplaceAllString(name, "-") }
