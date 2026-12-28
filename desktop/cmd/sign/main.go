// Command sign writes the .sig file in the release workflow. The private key comes from
// DESKTOP_SIGN_KEY (base64 of the 32 byte Ed25519 seed) and is never printed.
//
//	sign <version> <msi> <out.sig>
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"

	"wintray/internal/update"
)

var semver = regexp.MustCompile(`^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$`)

// sign returns the signature file. built is the public key in the app, if any.
func sign(secret, version string, exe []byte, built ed25519.PublicKey) (string, error) {
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(secret))
	if err != nil || len(seed) != ed25519.SeedSize {
		return "", errors.New("DESKTOP_SIGN_KEY is missing or is not a base64 32 byte Ed25519 key")
	}
	if !semver.MatchString(version) {
		return "", errors.New("the version must look like 1.2.3")
	}
	key := ed25519.NewKeyFromSeed(seed)
	if built != nil && !built.Equal(key.Public()) {
		return "", errors.New("DESKTOP_SIGN_KEY does not match internal/update/pubkey.txt")
	}
	sum := sha256.Sum256(exe)
	sig := ed25519.Sign(key, update.Message(version, hex.EncodeToString(sum[:])))
	return base64.StdEncoding.EncodeToString(sig) + "\n", nil
}

func run(args []string) error {
	if len(args) != 3 {
		return errors.New("usage: sign <version> <msi> <out.sig>")
	}
	exe, err := os.ReadFile(args[1])
	if err != nil {
		return err
	}
	built := update.New("").Key
	sig, err := sign(os.Getenv("DESKTOP_SIGN_KEY"), args[0], exe, built)
	if err != nil {
		return err
	}
	if built == nil {
		fmt.Fprintln(os.Stderr, "warning: pubkey.txt is empty, so this app will not update itself")
	}
	return os.WriteFile(args[2], []byte(sig), 0o644)
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "sign:", err)
		os.Exit(1)
	}
}
