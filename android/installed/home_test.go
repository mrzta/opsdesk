package installed

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// a network at somebody's home, with one device on it that answers like a website
const (
	homeNet = "192.168.77.0/24"
	homeNAS = "192.168.77.20"
)

// atHome says whether the phone reaches the device at home.
func (t *trial) atHome() bool {
	t.heard, _ = t.run("adb", "shell", `(printf 'HEAD / HTTP/1.0\r\n\r\n'; sleep 2) | nc -w 4 `+homeNAS+` 80 2>&1 | head -1`)
	return strings.Contains(t.heard, "HTTP/")
}

// member is a Linux machine with the server's VPN on it.
func (t *trial) member(s *server, name string, more ...string) (address string) {
	t.Helper()
	s.op("clients.add", map[string]any{"name": name, "profile": "full"})
	conf := t.must("docker", "exec", s.name, "opsdesk", "helper", "conf", name)
	address = regexp.MustCompile(`(?m)^Address\s*=\s*([\d.]+)`).FindStringSubmatch(conf)[1]
	t.must("docker", append(append([]string{"run", "-d", "--rm", "--name", name, "--user", "0", "--cap-add", "NET_ADMIN", "--entrypoint", "sleep"}, more...),
		os.Getenv("OPSDESK_IMAGE"), "infinity")...)
	t.Cleanup(func() { _, _ = t.run("docker", "rm", "-f", name) })
	file := base64.StdEncoding.EncodeToString([]byte(regexp.MustCompile(`(?m)^(Address|DNS|MTU)\s*=.*\n`).ReplaceAllString(conf, "")))
	network := address[:strings.LastIndex(address, ".")] + ".0/24"
	t.inside(name, "set -e; echo "+file+" | base64 -d > /tmp/wg; ip link add wg0 type wireguard; wg setconf wg0 /tmp/wg; ip addr add "+address+"/32 dev wg0; "+
		"ip link set wg0 mtu 1420 up; ip route add "+network+" dev wg0 src "+address)
	return address
}

func (t *trial) inside(name, script string) string {
	t.Helper()
	return t.must("docker", "exec", name, "bash", "-c", script)
}

// aSharedNetwork: a PC at home shares its network. The phone reaches the device there once the admin says so, and only then. So does
// a phone that goes straight to an exit node, which sends everything from its address there.
func (t *trial) aSharedNetwork(s *server) {
	t.Helper()
	program := filepath.Join(os.TempDir(), "share.test")
	t.must("bash", "-c", "cd ../../desktop && CGO_ENABLED=0 go test -c -o "+program+" ./internal/vpn/share")
	t.must("docker", "network", "create", "--subnet", homeNet, "trial-home")
	t.Cleanup(func() { _, _ = t.run("docker", "network", "rm", "trial-home") })
	t.must("docker", "run", "-d", "--rm", "--name", "trial-nas", "--network", "trial-home", "--ip", homeNAS, "nginx:alpine")
	t.Cleanup(func() { _, _ = t.run("docker", "rm", "-f", "trial-nas") })
	pc := t.member(s, "lenovo", "-v", program+":/share.test:ro")
	t.must("docker", "network", "connect", "--ip", "192.168.77.10", "trial-home", "lenovo")
	server := pc[:strings.LastIndex(pc, ".")] + ".1"
	t.must("docker", "exec", "-d", "-e", "OPSDESK_SHARE="+server+":"+s.web+" "+pc+" "+homeNet, "lenovo", "bash", "-c",
		"/share.test -test.run TestAtAServer -test.v -test.timeout 20m > /tmp/log 2>&1")
	says := func(word string) func() bool {
		return func() bool {
			t.heard, _ = t.run("docker", "exec", "lenovo", "tail", "-n", "4", "/tmp/log")
			return strings.Contains(t.heard, word)
		}
	}
	t.soon("the PC offers its network", 40*time.Second, says("offered"))
	if t.atHome() {
		t.Fatal("nobody allowed it, and the phone is in")
	}
	allow := func(on, all bool) {
		s.op("clients.share_lan", map[string]any{"name": "lenovo", "net": homeNet, "on": on, "all": all})
	}
	allow(true, false)
	t.soon("the PC shares it with its own person's devices", 30*time.Second, says("shared"))
	time.Sleep(3 * time.Second)
	if t.atHome() {
		t.Fatal("it is for the devices of the same person, and the phone of another one is in")
	}
	allow(true, true)
	t.soon("shared with everybody: the phone reaches the device at home", 40*time.Second, t.atHome)
	if !t.online() {
		t.Fatalf("and websites do not answer any more: %q", t.heard)
	}

	// By name: what was added by hand, and a device. A name that is nobody's is asked nowhere else.
	s.op("names.ending", map[string]any{"ending": "vpn.example.com"})
	s.op("names.set", map[string]any{"name": "printer", "address": homeNAS})
	named := func(name, address string) bool {
		out, _ := t.run("adb", "shell", "ping -c 1 -W 2 "+name+" 2>&1 | head -1")
		t.heard = strings.TrimSpace(out)
		return strings.Contains(out, "("+address+")")
	}
	t.soon("the phone knows the device at home by its name", 40*time.Second, func() bool { return named("printer.vpn.example.com", homeNAS) })
	if !named("lenovo.vpn.example.com", pc) {
		t.Fatalf("it does not know the PC by its name: %q", t.heard)
	}
	if named("nobody.vpn.example.com", "") || !strings.Contains(t.heard, "unknown host") {
		t.Fatalf("a name that is nobody's: %q", t.heard)
	}
	t.press("Your devices")
	t.until(40*time.Second, "printer.vpn.example.com")
	t.picture("8-your-devices")
	t.press("Close")

	// Straight to an exit node, with one tunnel for that and for this server. The exit itself is not there.
	const outside, exit = "10.30.1.7", "trial-exit"
	own := t.member(s, "straight")
	key := func() string { return strings.TrimSpace(t.must("docker", "exec", s.name, "wg", "genkey")) }
	given := fmt.Sprintf(`{"key":"%s","pub":"%s","endpoint":"203.0.113.9:1337","address":"10.20.30.40","ask":"10.0.0.243"}`, key(), key())
	t.must("bash", "-c", "echo '"+given+"' | docker exec -i "+s.name+" opsdesk helper provider-set "+exit)
	t.must("docker", "exec", s.name, "opsdesk", "helper", "exit-direct", "straight", exit, outside)
	t.inside("straight", "ip addr del "+own+"/32 dev wg0; ip addr add "+outside+"/32 dev wg0; ip addr add "+own+"/32 dev wg0; "+
		"ip route add "+homeNet+" dev wg0 src "+outside+"; ip route add 1.1.1.1 dev wg0 src "+outside+"; ip route add 9.9.9.9 dev wg0 src "+own)
	web := func(to string) string {
		out, _ := t.run("docker", "exec", "straight", "timeout", "5", "bash", "-c", `exec 3<>/dev/tcp/`+to+`/80 && printf 'HEAD / HTTP/1.0\r\n\r\n' >&3 && head -1 <&3`)
		return out
	}
	t.soon("a phone with an exit node reaches the device at home", 20*time.Second, func() bool { t.heard = web(homeNAS); return strings.Contains(t.heard, "HTTP/") })
	for _, to := range []string{"1.1.1.1", "9.9.9.9"} {
		if out := web(to); strings.Contains(out, "HTTP/") {
			t.Fatalf("its internet leaves through the server: %s %q", to, out)
		}
	}
	t.say("and its internet does not leave through the server")

	allow(false, false)
	t.soon("no longer allowed: the phone is out", 20*time.Second, func() bool { return !t.atHome() })
	if out := web(homeNAS); strings.Contains(out, "HTTP/") {
		t.Fatalf("and the other phone is not: %q", out)
	}
	if !t.online() {
		t.Fatalf("websites do not answer any more: %q", t.heard)
	}
}
