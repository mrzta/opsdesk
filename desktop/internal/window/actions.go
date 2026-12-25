package window

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strings"
	"unicode"

	"wintray/internal/winupd"
)

// MaxMessage is the largest message accepted from the page.
const MaxMessage = 4096

// Action is one validated command from the page. Only the fixed list below exists.
type Action struct {
	Name string
	Path string   // open_page
	On   bool     // set_dns, set_kill, set_startup, set_auto_update, manage
	Exit string   // choose_exit ("" is None)
	IDs  []string // install_updates
}

var actionFields = map[string][]string{
	"ready":              {},
	"setup":              {},
	"use_vpn":            {},
	"import_conf":        {},
	"connect":            {},
	"disconnect":         {},
	"check_leaks":        {},
	"check_updates":      {},
	"restart":            {},
	"check_app_updates":  {},
	"install_app_update": {},
	"mute_hour":          {},
	"mute_tomorrow":      {},
	"unmute":             {},
	"new_token":          {},
	"check_cert":         {},
	"about":              {},
	"disconnect_all":     {},
	"uninstall":          {},
	"remove_wireguard":   {},
	"cancel_power":       {},
	"retry_server":       {},
	"open_page":          {"path"},
	"choose_exit":        {"exit"},
	"set_dns":            {"on"},
	"set_kill":           {"on"},
	"set_startup":        {"on"},
	"set_auto_update":    {"on"},
	"manage":             {"on"},
	"install_updates":    {"ids"},
}

// ActionNames lists the fixed actions in sorted order.
func ActionNames() []string {
	names := make([]string, 0, len(actionFields))
	for name := range actionFields {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func validServerPath(p string) bool {
	if p == "" || len(p) > 300 || !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") {
		return false
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f || r == '\\' || unicode.IsControl(r) {
			return false
		}
	}
	u, err := url.Parse(p)
	return err == nil && u.Scheme == "" && u.Host == "" && u.User == nil
}

func validName(s string, max int) bool {
	if len(s) > max {
		return false
	}
	for _, r := range s {
		if r == 0 || r == 0x7f || unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// ParseAction checks one message from the page against the fixed list. Unknown actions,
// fields, types or values are refused so the caller can drop and log them.
func ParseAction(message string) (Action, error) {
	if message == "" {
		return Action{}, errors.New("empty message")
	}
	if len(message) > MaxMessage {
		return Action{}, errors.New("message too large")
	}
	if !json.Valid([]byte(message)) {
		return Action{}, errors.New("not JSON")
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(message)))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return Action{}, errors.New("not an object")
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return Action{}, errors.New("not an object")
	}
	raw := map[string]json.RawMessage{}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return Action{}, errors.New("not an object")
		}
		key, ok := keyTok.(string)
		if !ok {
			return Action{}, errors.New("not an object")
		}
		if _, dup := raw[key]; dup {
			return Action{}, fmt.Errorf("duplicate field %q", Clean(key, 60))
		}
		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			return Action{}, errors.New("not an object")
		}
		raw[key] = val
	}
	if tok, err := dec.Token(); err != nil {
		return Action{}, errors.New("not an object")
	} else if delim, ok := tok.(json.Delim); !ok || delim != '}' {
		return Action{}, errors.New("not an object")
	}
	if err := onlyEOF(dec); err != nil {
		return Action{}, err
	}
	rawAction, ok := raw["action"]
	if !ok {
		return Action{}, errors.New("no action")
	}
	var name string
	if err := json.Unmarshal(rawAction, &name); err != nil || name == "" {
		return Action{}, errors.New("action must be text")
	}
	allowed, known := actionFields[name]
	if !known {
		return Action{}, fmt.Errorf("unknown action %q", Clean(name, 60))
	}
	allowedSet := make(map[string]bool, len(allowed))
	for _, f := range allowed {
		allowedSet[f] = true
	}
	for field := range raw {
		if field == "action" {
			continue
		}
		if !allowedSet[field] {
			return Action{}, fmt.Errorf("action %q: unexpected field %q", name, Clean(field, 60))
		}
	}
	if len(raw)-1 != len(allowed) {
		return Action{}, fmt.Errorf("action %q: missing argument", name)
	}
	a := Action{Name: name}
	for _, field := range allowed {
		value := raw[field]
		switch field {
		case "path":
			var p string
			if err := json.Unmarshal(value, &p); err != nil {
				return Action{}, errors.New("path must be text")
			}
			if !validServerPath(p) {
				return Action{}, errors.New("path must be a server page path")
			}
			a.Path = p
		case "exit":
			var exit string
			if err := json.Unmarshal(value, &exit); err != nil {
				return Action{}, errors.New("exit must be text")
			}
			if !validName(exit, 100) {
				return Action{}, errors.New("exit name is not valid")
			}
			a.Exit = exit
		case "on":
			var on bool
			if err := json.Unmarshal(value, &on); err != nil {
				return Action{}, errors.New("on must be true or false")
			}
			a.On = on
		case "ids":
			var ids []string
			if err := json.Unmarshal(value, &ids); err != nil {
				return Action{}, errors.New("ids must be a list of text")
			}
			clean, err := winupd.CleanIDs(ids)
			if err != nil {
				return Action{}, err
			}
			a.IDs = clean
		}
	}
	return a, nil
}

func onlyEOF(dec *json.Decoder) error {
	var extra any
	err := dec.Decode(&extra)
	if errors.Is(err, io.EOF) {
		return nil
	}
	return errors.New("trailing text")
}
