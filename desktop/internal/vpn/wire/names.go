package wire

import (
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/net/publicsuffix"
)

var ending = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)
var label = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// Ending looks at what the names of the other devices end in. The owner of the server chose it. public: it is a domain that somebody can
// have on the internet, so the person at this PC has to agree. One that many domains share is never taken: it would be all of them.
func Ending(text string) (public bool, err error) {
	last := text[strings.LastIndexByte(text, '.')+1:]
	if len(text) > 100 || !ending.MatchString(text) || slices.Contains([]string{"local", "localhost"}, last) {
		return false, errors.New("the ending of the names is not valid")
	}
	suffix, known := publicsuffix.PublicSuffix(text)
	if public = (known || strings.Contains(suffix, ".")) && last != "arpa"; public && suffix == text {
		return true, errors.New("the ending of the names belongs to many domains")
	}
	return public, nil
}

// Self is the name of this PC as it would be the word of a name, or "".
func Self(hostname string) string {
	word, _, _ := strings.Cut(strings.ToLower(hostname), ".")
	return word
}

// HostsLine is the line of a name in the system's own list: the address, the name, and the word before its ending. With that word a
// device can be called without the ending (ssh lenovo), as the server's DNS answers it too. Not when the word is the name of this PC
// itself or localhost: those are this PC, whatever a server says.
func HostsLine(address, name, self string) string {
	word, _, whole := strings.Cut(name, ".")
	if !whole || !label.MatchString(word) || word == "localhost" || word == self {
		return address + " " + name
	}
	return address + " " + name + " " + word
}

// GoodNames refuses what could send anybody somewhere else: only names with this ending and one word before it, and only private
// addresses.
func GoodNames(names map[string]string, end string) error {
	if len(names) == 0 {
		return nil
	}
	if len(names) > 500 {
		return errors.New("the server has too many names")
	}
	if _, err := Ending(end); err != nil {
		return err
	}
	for name, address := range names {
		word, ours := strings.CutSuffix(name, "."+end)
		if ip, err := netip.ParseAddr(address); err != nil || !ip.Is4() || !ip.IsPrivate() || !ours || !label.MatchString(word) {
			return errors.New("the server gave a name that is not one of your devices'")
		}
	}
	return nil
}
