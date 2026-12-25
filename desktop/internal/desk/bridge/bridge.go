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

	"wintray/internal/window"
)

const (
	MaxMessage = 4096
	MaxTitle   = 120
	MaxBody    = 300
	MaxID      = 200
	maxPlaceID = 128
)

// Message is one accepted page message: a note to show, one id to remove, the busy state,
// a click on the update row, the "This PC's VPN" side entry, the sign-in state, whether the
// live link is down, or the colour scheme.
type Message struct {
	Action string
	ID     string
	Title  string
	Body   string
	Open   string
	Urgent bool
	Failed bool
	On     bool
	Do     string
	Scheme string
}

// ParseMessage accepts only the exact note and unote objects with the right field types and limits.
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
	case "note":
		if len(fields) != 6 {
			return Message{}, errors.New("wrong fields")
		}
		for _, name := range []string{"id", "title", "body", "open", "urgent"} {
			if _, ok := fields[name]; !ok {
				return Message{}, errors.New("missing field")
			}
		}
		id, err := text(fields["id"])
		if err != nil || id == "" || runes(id) > MaxID {
			return Message{}, errors.New("bad id")
		}
		title, err := text(fields["title"])
		if err != nil || runes(title) > MaxTitle {
			return Message{}, errors.New("bad title")
		}
		body, err := text(fields["body"])
		if err != nil || runes(body) > MaxBody {
			return Message{}, errors.New("bad body")
		}
		open, err := text(fields["open"])
		if err != nil || !knownPlace(open) {
			return Message{}, errors.New("bad open")
		}
		urgent, err := truth(fields["urgent"])
		if err != nil {
			return Message{}, errors.New("bad urgent")
		}
		return Message{Action: "note", ID: id, Title: title, Body: body, Open: open, Urgent: urgent}, nil
	case "unote":
		if len(fields) != 2 {
			return Message{}, errors.New("wrong fields")
		}
		rawID, ok := fields["id"]
		if !ok {
			return Message{}, errors.New("missing field")
		}
		id, err := text(rawID)
		if err != nil || id == "" || runes(id) > MaxID {
			return Message{}, errors.New("bad id")
		}
		return Message{Action: "unote", ID: id}, nil
	case "busy":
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
		return Message{Action: "busy", On: on}, nil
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
	case "scheme":
		if len(fields) != 2 {
			return Message{}, errors.New("wrong fields")
		}
		rawID, ok := fields["id"]
		if !ok {
			return Message{}, errors.New("missing field")
		}
		id, err := text(rawID)
		if err != nil || !window.KnownScheme(id) {
			return Message{}, errors.New("bad scheme")
		}
		return Message{Action: "scheme", Scheme: id}, nil
	case "notifications":
		if len(fields) != 1 {
			return Message{}, errors.New("wrong fields")
		}
		return Message{Action: "notifications"}, nil
	case "finished":
		if len(fields) != 5 {
			return Message{}, errors.New("wrong fields")
		}
		for _, name := range []string{"id", "title", "failed", "open"} {
			if _, ok := fields[name]; !ok {
				return Message{}, errors.New("missing field")
			}
		}
		id, err := text(fields["id"])
		if err != nil || id == "" || runes(id) > MaxID {
			return Message{}, errors.New("bad id")
		}
		title, err := text(fields["title"])
		if err != nil || runes(title) > MaxTitle {
			return Message{}, errors.New("bad title")
		}
		failed, err := truth(fields["failed"])
		if err != nil {
			return Message{}, errors.New("bad failed")
		}
		open, err := text(fields["open"])
		if err != nil || !knownPlace(open) {
			return Message{}, errors.New("bad open")
		}
		return Message{Action: "finished", ID: id, Title: title, Open: open, Failed: failed}, nil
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

func runes(s string) int { return utf8.RuneCountInString(s) }

// knownPlace is the same small set of places toast.ParseLaunch accepts: home or one machine.
func knownPlace(place string) bool {
	if place == "#/" {
		return true
	}
	if place == "#/pc" {
		return true
	}
	id, ok := strings.CutPrefix(place, "#/m/")
	if !ok || id == "" || len(id) > maxPlaceID || strings.Trim(id, ".") == "" {
		return false
	}
	for _, r := range id {
		if !idRune(r) {
			return false
		}
	}
	return true
}

func idRune(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
		r == '.' || r == '_' || r == ':' || r == '-'
}
