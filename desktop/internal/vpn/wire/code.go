package wire

import (
	"bytes"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
)

// CodePrefix starts the code that a new server's installer shows for its first device.
const CodePrefix = "OPSDESK1"

// IsCode says whether a pasted text is such a code, whole or not.
func IsCode(s string) bool { return strings.HasPrefix(cleanCode(s), CodePrefix) }

func cleanCode(s string) string { return strings.ToUpper(strings.Join(strings.Fields(s), "")) }

// ParseCode reads the code: the VPN's settings, the device's private key, the server's address inside
// the VPN and the SHA-256 of its certificate. docker/first-device makes it.
func ParseCode(s string) (settings *Settings, private, address, certificate string, err error) {
	bad := errors.New("The code is not complete. Copy all of it, from " + CodePrefix + " to the end.")
	raw, e := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.TrimPrefix(cleanCode(s), CodePrefix))
	const fixed, sum = 4 * 32, 4
	if e != nil || !IsCode(s) || len(raw) <= fixed+sum {
		return nil, "", "", "", bad
	}
	body := raw[:len(raw)-sum]
	if check := sha256.Sum256(body); !bytes.Equal(check[:sum], raw[len(body):]) {
		return nil, "", "", "", bad
	}
	lines := strings.Split(string(body[fixed:]), "\n")
	if len(lines) != 5 {
		return nil, "", "", "", errors.New("This code is from a newer server. Update the app first.")
	}
	key := func(n int) string { return base64.StdEncoding.EncodeToString(body[n*32 : (n+1)*32]) }
	conf := "[Interface]\nPrivateKey = " + key(0) + "\nAddress = " + lines[1] + "\nDNS = " + lines[3] +
		"\n[Peer]\nPresharedKey = " + key(1) + "\nPublicKey = " + key(2) + "\nEndpoint = " + lines[0] +
		"\nAllowedIPs = " + lines[2] + "\nPersistentKeepalive = 25\n"
	if settings, private, err = ParseConf(conf); err != nil {
		return nil, "", "", "", err
	}
	return settings, private, lines[4], hex.EncodeToString(body[3*32 : fixed]), nil
}
