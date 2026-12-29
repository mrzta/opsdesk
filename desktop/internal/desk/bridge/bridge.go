// Package bridge parses the small messages the app's page sends to the program.
// It is deliberately strict: unknown or duplicate fields, wrong types and overlong
// text are refused, because the page and the program are separate security domains.
package bridge

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode/utf8"
)

const MaxMessage = 4096

// Message is one accepted page message: a click on the update row, the "This PC's VPN" side entry,
// the sign-in state, whether the live link is down, or the device that the app asked for.
type Message struct {
	Action string
	Open   string
	On     bool
	Do     string
	Conf   string // the VPN settings of a device that the page made for this PC, or
	Said   string // why it did not
}

// ParseMessage accepts only the exact messages below, with the right field types.
func ParseMessage(raw string) (Message, error) {
	if raw == "" || len(raw) > MaxMessage || !utf8.ValidString(raw) {
		return Message{}, errors.New("bad message")
	}
	fields, err := object(raw)
	if err != nil {
		return Message{}, err
	}
	action, ok := fields["action"]
	if !ok {
		return Message{}, errors.New("missing action")
	}
	actionText, err := text(action)
	if err != nil {
		return Message{}, errors.New("bad action")
	}
	switch actionText {
	case "update":
		if len(fields) != 2 {
			return Message{}, errors.New("wrong fields")
		}
		do, err := text(fields["do"])
		if err != nil || do != "state" && do != "check" && do != "install" {
			return Message{}, errors.New("bad do")
		}
		return Message{Action: "update", Do: do}, nil
	case "vpn":
		if len(fields) == 1 {
			return Message{Action: "vpn"}, nil
		}
		if len(fields) != 2 {
			return Message{}, errors.New("wrong fields")
		}
		rawOpen, ok := fields["open"]
		if !ok {
			return Message{}, errors.New("missing field")
		}
		open, err := text(rawOpen)
		if err != nil || open != "pc" && open != "away" {
			return Message{}, errors.New("bad open")
		}
		return Message{Action: "vpn", Open: open}, nil
	case "session":
		if len(fields) != 2 {
			return Message{}, errors.New("wrong fields")
		}
		rawOn, ok := fields["on"]
		if !ok {
			return Message{}, errors.New("missing field")
		}
		on, err := truth(rawOn)
		if err != nil {
			return Message{}, errors.New("bad on")
		}
		return Message{Action: "session", On: on}, nil
	case "device":
		if len(fields) != 2 {
			return Message{}, errors.New("wrong fields")
		}
		if raw, ok := fields["error"]; ok {
			said, err := text(raw)
			if err != nil || said == "" {
				return Message{}, errors.New("bad error")
			}
			return Message{Action: "device", Said: said}, nil
		}
		conf, err := text(fields["conf"])
		if err != nil || conf == "" {
			return Message{}, errors.New("bad conf")
		}
		return Message{Action: "device", Conf: conf}, nil
	case "offline":
		if len(fields) != 2 {
			return Message{}, errors.New("wrong fields")
		}
		rawOn, ok := fields["on"]
		if !ok {
			return Message{}, errors.New("missing field")
		}
		on, err := truth(rawOn)
		if err != nil {
			return Message{}, errors.New("bad on")
		}
		return Message{Action: "offline", On: on}, nil
	default:
		return Message{}, errors.New("unknown action")
	}
}

func object(raw string) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(strings.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return nil, errors.New("not JSON")
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, errors.New("not an object")
	}
	fields := map[string]json.RawMessage{}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, errors.New("not an object")
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, errors.New("not an object")
		}
		if _, dup := fields[key]; dup {
			return nil, errors.New("duplicate field")
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, errors.New("not an object")
		}
		fields[key] = value
	}
	if tok, err := dec.Token(); err != nil {
		return nil, errors.New("not an object")
	} else if d, ok := tok.(json.Delim); !ok || d != '}' {
		return nil, errors.New("not an object")
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing text")
	}
	return fields, nil
}

func text(raw json.RawMessage) (string, error) {
	b := bytes.TrimSpace(raw)
	if len(b) < 2 || b[0] != '"' {
		return "", errors.New("not text")
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil || !utf8.ValidString(s) {
		return "", errors.New("not text")
	}
	return s, nil
}

func truth(raw json.RawMessage) (bool, error) {
	switch string(bytes.TrimSpace(raw)) {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	return false, errors.New("not a boolean")
}

// knownPlace is the same small set of places toast.ParseLaunch accepts: Home or this PC's VPN.
func knownPlace(place string) bool { return place == "#/" || place == "#/pc" }
