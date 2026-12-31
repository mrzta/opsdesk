package ddns

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// A list is a file with one line for every name, and the token that may change it:
//
//	home.example.com   sealed:4f2c…
//	nas.another.org    sealed:9a1b…
//
// Several names with commas share the token of their line. A line that starts with # is a remark. A token is in it sealed (Seal), and
// then the key is in another file, DDNS_KEY_FILE; or as it is, for a list that is kept safe in another way.
//
// What sealing is for: the list alone, in a backup, on a screen or in a copy of the folder, gives no token away. It does not keep the
// tokens from who is root on the machine, who can read the key as well: nothing can, for a program that has to start by itself.

const sealed = "sealed:"

// readList adds the names of the list and their tokens.
func (c *Config) readList(file, keyFile string, read func(string) ([]byte, error)) error {
	text, err := read(file)
	if err != nil {
		return fmt.Errorf("the list of names could not be read from %s: is the file there, and may this program read it?", file)
	}
	var key []byte
	if c.Tokens == nil {
		c.Tokens = map[string]string{}
	}
	for i, line := range strings.Split(string(text), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		where := fmt.Sprintf("line %d of the list", i+1)
		parts := strings.Fields(line)
		if len(parts) != 2 {
			return fmt.Errorf("%s has to be a name and its token, with a space between them", where)
		}
		names, err := parseNames(parts[0])
		if err != nil || len(names) == 0 {
			return fmt.Errorf("%s does not start with a name like home.example.com", where)
		}
		tok := parts[1]
		if strings.HasPrefix(tok, sealed) {
			if key == nil {
				if keyFile == "" {
					return errors.New("the tokens in the list are sealed, and DDNS_KEY_FILE does not say where the key is")
				}
				if key, err = readKey(keyFile, read); err != nil {
					return err
				}
			}
			if tok, err = Open(key, tok); err != nil {
				return fmt.Errorf("the token in %s was not sealed with this key", where)
			}
		}
		if !token.MatchString(tok) {
			return fmt.Errorf("%s has no API token of Cloudflare after the name", where)
		}
		for _, n := range names {
			if c.Tokens[n] != "" {
				return fmt.Errorf("%s is in the list twice", n)
			}
			c.Tokens[n] = tok
			c.Names = append(c.Names, n)
		}
	}
	return nil
}

func readKey(file string, read func(string) ([]byte, error)) ([]byte, error) {
	text, err := read(file)
	if err != nil {
		return nil, fmt.Errorf("the key could not be read from %s: is the file there, and may this program read it?", file)
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(text)))
	if err != nil || len(key) != 32 {
		return nil, fmt.Errorf("%s is not a key: it is 32 bytes as base64, like  head -c 32 /dev/urandom | base64  makes", file)
	}
	return key, nil
}

// SealWith seals a token with the key in that file, for a line of the list.
func SealWith(keyFile, tok string, read func(string) ([]byte, error)) (string, error) {
	tok = strings.TrimSpace(tok)
	if !token.MatchString(tok) {
		return "", errors.New("that is not an API token of Cloudflare: it is one long word of letters and numbers")
	}
	if keyFile == "" {
		return "", errors.New("DDNS_KEY_FILE does not say where the key is")
	}
	key, err := readKey(keyFile, read)
	if err != nil {
		return "", err
	}
	return Seal(key, tok)
}

// Seal is the token as only who has the key can read it (AES-256-GCM), and it is another text every time.
func Seal(key []byte, tok string) (string, error) {
	box, err := box(key)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, box.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return sealed + base64.RawURLEncoding.EncodeToString(box.Seal(nonce, nonce, []byte(tok), nil)), nil
}

// Open is the token again. A text that was changed, or sealed with another key, is an error.
func Open(key []byte, text string) (string, error) {
	box, err := box(key)
	if err != nil {
		return "", err
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(text, sealed))
	if err != nil || len(raw) < box.NonceSize() {
		return "", errors.New("not sealed")
	}
	plain, err := box.Open(nil, raw[:box.NonceSize()], raw[box.NonceSize():], nil)
	if err != nil {
		return "", errors.New("not sealed with this key")
	}
	return string(plain), nil
}

func box(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, errors.New("the key is not 32 bytes")
	}
	return cipher.NewGCM(block)
}
