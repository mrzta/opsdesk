package secretbox

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSealing(t *testing.T) {
	dir := t.TempDir()
	if _, err := Unseal(Prefix+"AAAA", "p", dir); err == nil {
		t.Error("read without a key")
	}
	sealed, err := Seal("secret", "p", dir)
	if err != nil || !IsSealed(sealed) {
		t.Fatal(sealed, err)
	}
	if again, err := Seal(sealed, "p", dir); err != nil || again != sealed {
		t.Error("sealed twice", err)
	}
	if plain, err := Unseal(sealed, "p", dir); err != nil || plain != "secret" {
		t.Error(plain, err)
	}
	for _, bad := range []string{sealed + "AAAA", sealed[:len(sealed)-8], Prefix, Prefix + "AAAA", Prefix + "?"} {
		if got, err := Unseal(bad, "p", dir); err == nil {
			t.Errorf("%s reads as %q", bad, got)
		}
	}
	if UnsealOrBlank(sealed, "other", dir) != "" || UnsealOrBlank("plain", "p", dir) != "plain" {
		t.Error("used for something else, or changed although it is not sealed")
	}
	key := filepath.Join(dir, "master.key")
	if left, _ := filepath.Glob(filepath.Join(dir, ".*")); len(left) != 0 || createKey(key) != nil || UnsealOrBlank(sealed, "p", dir) != "secret" {
		t.Error("another key replaced the first, or something is left:", left)
	}
	if err := os.WriteFile(key, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Seal("x", "p", dir); err == nil {
		t.Error("sealed with a damaged key")
	}
}
