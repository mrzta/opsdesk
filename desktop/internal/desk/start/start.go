// Package start serves the embedded start page at its own fixed https name, and handles the
// small set of web messages it may send.
package start

import (
	"embed"
	"encoding/json"
	"errors"
	"io"
	"strings"

	"wintray/brand"
	"wintray/internal/desk/nav"
	"wintray/internal/desk/page"
)

// MaxMessage is the largest message accepted from the start page.
const MaxMessage = 4096

//go:embed index.html start.css start.js
var files embed.FS

// Resolve answers a request on the start page's own origin. Everything else is 404.
func Resolve(method, urlPath string) page.Response {
	if method != "GET" && method != "HEAD" {
		return page.MethodNotAllowed()
	}
	var name, ctype string
	switch urlPath {
	case "/", "/index.html":
		name, ctype = "index.html", "text/html; charset=utf-8"
	case "/start.css":
		name, ctype = "start.css", "text/css; charset=utf-8"
	case "/start.js":
		name, ctype = "start.js", "text/javascript; charset=utf-8"
	default:
		return page.NotFound()
	}
	body, err := files.ReadFile(name)
	if err != nil {
		return page.NotFound()
	}
	if name == "index.html" {
		body = []byte(strings.ReplaceAll(string(body), "__NAME__", brand.This.Name))
	}
	if method == "HEAD" {
		body = nil
	}
	return page.Response{Status: 200, Reason: "OK", ContentType: ctype, Body: body}
}

// SameOrigin reports whether a message source belongs to the start page.
func SameOrigin(source string) bool {
	return nav.IsStartOrigin(source)
}

// Message is one accepted message from the start page.
type Message struct {
	Action  string
	Address string
}

// ParseMessage accepts only the messages of start.js, with no extra or duplicate fields.
func ParseMessage(raw string) (Message, error) {
	if raw == "" || len(raw) > MaxMessage {
		return Message{}, errors.New("bad message")
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return Message{}, errors.New("not JSON")
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return Message{}, errors.New("not an object")
	}
	fields := map[string]json.RawMessage{}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return Message{}, errors.New("not an object")
		}
		key, ok := keyTok.(string)
		if !ok {
			return Message{}, errors.New("not an object")
		}
		if _, dup := fields[key]; dup {
			return Message{}, errors.New("duplicate field")
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return Message{}, errors.New("not an object")
		}
		fields[key] = value
	}
	if tok, err := dec.Token(); err != nil {
		return Message{}, errors.New("not an object")
	} else if d, ok := tok.(json.Delim); !ok || d != '}' {
		return Message{}, errors.New("not an object")
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return Message{}, errors.New("trailing text")
	}
	rawAction, ok := fields["action"]
	if !ok {
		return Message{}, errors.New("no action")
	}
	var action string
	if err := json.Unmarshal(rawAction, &action); err != nil {
		return Message{}, errors.New("bad action")
	}
	msg := Message{Action: action}
	switch action {
	case "ready", "cancel", "trust", "code", "file", "check", "install":
		if len(fields) != 1 {
			return Message{}, errors.New("unexpected field")
		}
	case "connect":
		if len(fields) != 2 {
			return Message{}, errors.New("missing or unexpected field")
		}
		rawAddress, ok := fields["address"]
		if !ok {
			return Message{}, errors.New("missing address")
		}
		if err := json.Unmarshal(rawAddress, &msg.Address); err != nil {
			return Message{}, errors.New("address must be text")
		}
		if len(msg.Address) > 2000 {
			return Message{}, errors.New("address too long")
		}
	default:
		return Message{}, errors.New("unknown action")
	}
	return msg, nil
}

// StateMessage is the JSON sent to the start page to show an address and optional reason. trust: the
// reason is about the server's certificate, and the person can accept it.
func StateMessage(address, reason string, trust bool) string {
	// A struct of strings and a bool always encodes.
	b, _ := json.Marshal(struct {
		Type    string `json:"type"`
		Address string `json:"address"`
		Reason  string `json:"reason"`
		Trust   bool   `json:"trust"`
	}{Type: "state", Address: address, Reason: reason, Trust: trust})
	return string(b)
}
