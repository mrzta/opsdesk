package firewall

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// This package holds a shortened copy of WireGuard's own firewall rules. When theirs change, a person compares the two
// and then puts the new sum here.
func TestWireGuardsOwnRulesAreTheOnesCopied(t *testing.T) {
	const seen = "43758e639cd63f38279c9a2ad4bbf5f4b73e81365b8130d466024cd23942e8ea"
	// On Linux nothing else needs this module, so it may not be here yet.
	if out, err := exec.Command("go", "mod", "download", "golang.zx2c4.com/wireguard/windows").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	dir, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", "golang.zx2c4.com/wireguard/windows").Output()
	if err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(filepath.Join(strings.TrimSpace(string(dir)), "tunnel", "firewall", "*.go"))
	slices.Sort(files)
	sum := sha256.New()
	for _, name := range files {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		sum.Write(data)
	}
	if got := hex.EncodeToString(sum.Sum(nil)); got != seen {
		t.Fatalf("WireGuard changed its firewall rules in %s: %s", strings.TrimSpace(string(dir)), got)
	}
}
