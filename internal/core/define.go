package core

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
)

// define registers an operation whose inputs are the fields of In. A field without a `def` tag is required;
// `type` names a type that Go does not have, and `secret` marks a password. outputs is "name:type, name:type".
func define[In any](r *Registry, id string, mode Mode, summary, errors, outputs string,
	run func(ctx context.Context, op OpContext, in In) (any, error)) {
	spec := Spec{ID: id, Mode: mode, Summary: summary, Inputs: inputsOf[In](id), Outputs: []OutputDesc{}, Errors: strings.Fields(errors)}
	for _, o := range splitTop(outputs, ", ") {
		if name, tp, ok := strings.Cut(o, ":"); ok {
			spec.Outputs = append(spec.Outputs, OutputDesc{Name: name, Type: tp})
		}
	}
	// What the request itself says (address, browser) and files are not for a client to choose or get as data.
	spec.Private = id == "backups.create" || slices.ContainsFunc(spec.Inputs, func(f FieldDesc) bool {
		return f.Name == "remote_addr" || f.Name == "user_agent"
	})
	spec.Handler = func(ctx context.Context, op OpContext, raw json.RawMessage) (any, error) {
		var in In
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, inputError(err.Error())
		}
		return run(ctx, op, in)
	}
	r.Register(spec)
}

func inputsOf[In any](id string) []FieldDesc {
	out := []FieldDesc{}
	t := reflect.TypeFor[In]()
	for i := range t.NumField() {
		f := t.Field(i)
		d := FieldDesc{Name: f.Tag.Get("json"), Type: f.Tag.Get("type"), Secret: f.Tag.Get("secret") != ""}
		def, hasDefault := f.Tag.Lookup("def")
		d.Required = !hasDefault
		kind := f.Type.Kind()
		if d.Type == "" {
			switch kind {
			case reflect.String:
				d.Type = "str"
			case reflect.Bool:
				d.Type = "bool"
			case reflect.Int, reflect.Int64:
				d.Type = "int"
			case reflect.Slice:
				d.Type = "tuple[str, ...]"
			default:
				panic(fmt.Sprintf("%s: %s needs a type tag", id, f.Name))
			}
		}
		if hasDefault {
			switch kind {
			case reflect.String:
				d.Default = def
			case reflect.Bool:
				d.Default = def == "true"
			case reflect.Int, reflect.Int64:
				n, err := strconv.ParseInt(def, 10, 64)
				if err != nil {
					panic(fmt.Sprintf("%s: default of %s: %v", id, f.Name, err))
				}
				d.Default = n
			case reflect.Slice:
				d.Default = []string{}
			case reflect.Map: // only "null"
				d.Default = nil
			}
		}
		out = append(out, d)
	}
	return out
}

func fail(code, message string, status int) error {
	return &OpError{Code: code, Message: message, Status: status}
}
