package core

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Mode says whether an operation changes something.
type Mode string

const (
	ModeRead  Mode = "read"
	ModeWrite Mode = "write"
)

// FieldDesc is an input or an output of an operation, as GET /api/v1 shows it.
type FieldDesc struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Required bool   `json:"required"`
	Default  any    `json:"default"`
	Secret   bool   `json:"secret,omitempty"`
}

type outputDesc struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

// Spec is an operation.
type Spec struct {
	ID      string       `json:"id"`
	Area    string       `json:"area"`
	Mode    Mode         `json:"mode"`
	Summary string       `json:"summary"`
	Inputs  []FieldDesc  `json:"inputs"`
	Outputs []outputDesc `json:"outputs"`
	Errors  []string     `json:"errors"`
	Private bool         `json:"-"` // only for the server itself, not in the API
	run     func(ctx context.Context, op OpContext, input json.RawMessage) (any, error)
}

// Registry is every operation, by its id.
type Registry struct{ ops map[string]Spec }

func NewRegistry() *Registry {
	r := &Registry{ops: map[string]Spec{}}
	for _, register := range []func(*Registry){
		RegisterClients, RegisterWebInterface, RegisterSecurity, RegisterDevices, RegisterInvites, RegisterPasskeys, RegisterPCs, RegisterPeople,
		RegisterLinks, RegisterShares, RegisterNames, RegisterProviders, RegisterAppStatus, RegisterDNS, RegisterServer, RegisterNetwork, RegisterBackups,
		RegisterUpdates, RegisterReports, RegisterMail, RegisterReach,
	} {
		register(r)
	}
	return r
}

// Public is the operation of the API with this id.
func (r *Registry) Public(id string) (Spec, bool) {
	spec, ok := r.ops[id]
	return spec, ok && !spec.Private
}

// List is the API, sorted by id.
func (r *Registry) List() []Spec {
	var out []Spec
	for _, id := range slices.Sorted(maps.Keys(r.ops)) {
		if spec, ok := r.Public(id); ok {
			out = append(out, spec)
		}
	}
	return out
}

// Execute runs an operation with input that Input checked, or that this program made itself.
func (r *Registry) Execute(ctx context.Context, id string, op OpContext, input json.RawMessage) (any, error) {
	out, err := r.ops[id].run(ctx, op, input)
	if err == nil {
		return out, nil
	}
	err = helperFailed(err)
	if known, ok := err.(*OpError); ok {
		said := known.Message
		if known.private {
			said = "(only told to who asked)"
		}
		log.Printf("op=%s code=%s status=%d: %s", id, known.Code, known.Status, said)
	} else {
		log.Printf("ERROR op=%s: %v", id, err)
	}
	return nil, err
}

var nextOutput = regexp.MustCompile(`, (\w+:)`)

// define registers an operation whose inputs are the fields of In. A field without a `def` tag is required;
// `type` names a type that Go does not have, and `secret` marks a password. outputs is "name:type, name:type".
func define[In any](r *Registry, id string, mode Mode, summary, errors, outputs string,
	run func(ctx context.Context, op OpContext, in In) (any, error)) {
	area, _, _ := strings.Cut(id, ".")
	spec := Spec{ID: id, Area: area, Mode: mode, Summary: summary, Inputs: inputsOf[In](), Outputs: []outputDesc{}, Errors: strings.Fields(errors)}
	for o := range strings.Lines(nextOutput.ReplaceAllString(outputs, "\n$1")) {
		name, tp, _ := strings.Cut(strings.TrimSpace(o), ":")
		spec.Outputs = append(spec.Outputs, outputDesc{name, tp})
	}
	// What the request itself says (its browser) and files are not for a client to choose or get as data.
	spec.Private = id == "backups.create" || id == "invites.open"
	spec.run = func(ctx context.Context, op OpContext, raw json.RawMessage) (any, error) {
		var in In
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, inputError(err.Error())
		}
		return run(ctx, op, in)
	}
	r.ops[id] = spec
}

func inputsOf[In any]() []FieldDesc {
	out := []FieldDesc{}
	t := reflect.TypeFor[In]()
	for i := range t.NumField() {
		f := t.Field(i)
		d := FieldDesc{Name: f.Tag.Get("json"), Type: f.Tag.Get("type"), Secret: f.Tag.Get("secret") != ""}
		def, optional := f.Tag.Lookup("def")
		d.Required = !optional
		usual := ""
		switch f.Type.Kind() {
		case reflect.String:
			usual, d.Default = "str", def
		case reflect.Bool:
			usual, d.Default = "bool", def == "true"
		case reflect.Int, reflect.Int64:
			n, _ := strconv.Atoi(def)
			usual, d.Default = "int", n
		case reflect.Slice:
			usual, d.Default = "tuple[str, ...]", []string{}
		}
		if d.Type == "" {
			d.Type = usual
		}
		if d.Required {
			d.Default = nil
		}
		out = append(out, d)
	}
	return out
}

func inputError(message string) error { return fail("invalid_input", message, 400) }

// DecodeBody reads the JSON body of an operation. What is not JSON counts as no input, and JSON that is not an
// object is refused.
func DecodeBody(raw []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if dec.Decode(&v) != nil || v == nil {
		return nil, nil
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, nil
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, inputError("The body must be a JSON object.")
	}
	return m, nil
}

// QueryData is the query of a read operation as data: a text, or a list of texts when a name is repeated.
func QueryData(query map[string][]string) map[string]any {
	out := map[string]any{}
	for k, texts := range query {
		if out[k] = texts[0]; len(texts) > 1 {
			list := []any{}
			for _, text := range texts {
				list = append(list, text)
			}
			out[k] = list
		}
	}
	return out
}

// Input checks what a client sent against the inputs of an operation, and fills in the defaults.
func (s Spec) Input(data map[string]any, fromQuery bool) (json.RawMessage, error) {
	unknown := slices.DeleteFunc(slices.Sorted(maps.Keys(data)), func(name string) bool {
		return slices.ContainsFunc(s.Inputs, func(f FieldDesc) bool { return f.Name == name })
	})
	if len(unknown) > 0 {
		return nil, inputError("unknown input: " + strings.Join(unknown, ", "))
	}
	out := map[string]any{}
	for _, f := range s.Inputs {
		v, given := data[f.Name]
		if !given && f.Required {
			return nil, inputError(f.Name + " is required")
		}
		var err error
		if out[f.Name] = f.Default; given {
			out[f.Name], err = coerce(f.Name, f.Type, v, fromQuery)
		}
		if err != nil {
			return nil, err
		}
	}
	return json.Marshal(out)
}

// coerce is v as a value of type tp. In a query everything is text.
func coerce(name, tp string, v any, fromQuery bool) (any, error) {
	if inner, ok := strings.CutSuffix(tp, " | None"); ok {
		if v == nil {
			return nil, nil
		}
		got, err := coerce(name, inner, v, fromQuery)
		if err != nil {
			err = inputError(name + " has the wrong type")
		}
		return got, err
	}
	text, isText := v.(string)
	fromQuery = fromQuery && isText
	if inner, ok := strings.CutPrefix(tp, "tuple["); ok {
		list, ok := v.([]any)
		if fromQuery {
			list, ok = []any{v}, true
		}
		if !ok {
			return nil, inputError(name + " must be a list")
		}
		out := []any{}
		for _, item := range list {
			got, err := coerce(name, strings.TrimSuffix(inner, ", ...]"), item, fromQuery)
			if err != nil {
				return nil, err
			}
			out = append(out, got)
		}
		return out, nil
	}
	switch tp {
	case "str":
		if !isText {
			return nil, inputError(name + " must be text")
		}
	case "bool":
		on, ok := v.(bool)
		if text = strings.ToLower(text); fromQuery {
			on = text == "true" || text == "1"
			ok = on || text == "false" || text == "0"
		}
		if !ok {
			return nil, inputError(name + " must be true or false")
		}
		return on, nil
	case "int":
		n, ok := v.(json.Number)
		if fromQuery {
			i, err := strconv.ParseInt(strings.TrimSpace(text), 10, 64)
			n, ok = json.Number(strconv.FormatInt(i, 10)), err == nil
		}
		if !ok || strings.ContainsAny(n.String(), ".eE") {
			return nil, inputError(name + " must be a whole number")
		}
		return n, nil
	case "float":
		n, _ := v.(json.Number)
		if fromQuery {
			n = json.Number(strings.TrimSpace(text))
		}
		f, err := n.Float64()
		if err != nil {
			return nil, inputError(name + " must be a number")
		}
		return f, nil
	case "dict[str, Any]":
		if _, ok := v.(map[string]any); !ok {
			return nil, inputError(name + " must be an object")
		}
	}
	return v, nil
}

func fail(code, message string, status int) error {
	return &OpError{Code: code, Message: message, Status: status}
}

// OpError is a refusal: a code for programs, and a text for people.
type OpError struct {
	Code, Message string
	Status        int  // of HTTP
	private       bool // its text can hold somebody's mail address: not for the log
}

func (e *OpError) Error() string { return e.Message }
