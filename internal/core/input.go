package core

import (
	"bytes"
	"encoding/json"
	"io"
	"math/big"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

func inputError(message string) *OpError {
	return &OpError{Code: "invalid_input", Message: message, Status: 400}
}

// DecodeBody reads the JSON body of an operation. Like Python, anything that is not JSON counts as no input,
// and JSON that is not an object is refused.
func DecodeBody(raw []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return map[string]any{}, nil
	}
	if _, err := dec.Token(); err != io.EOF {
		return map[string]any{}, nil
	}
	switch m := v.(type) {
	case nil:
		return map[string]any{}, nil
	case map[string]any:
		return m, nil
	}
	return nil, inputError("The body must be a JSON object.")
}

// BuildInput checks data against the declared inputs of an operation and fills in the defaults
// (api_v1.build_input). Values of a query are text, or a list of texts when a name is repeated.
func BuildInput(spec Spec, data map[string]any, fromQuery bool) (json.RawMessage, error) {
	known := make(map[string]bool, len(spec.Inputs))
	for _, f := range spec.Inputs {
		known[f.Name] = true
	}
	var unknown []string
	for k := range data {
		if !known[k] {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return nil, inputError("unknown input: " + strings.Join(unknown, ", "))
	}
	out := make(map[string]any, len(spec.Inputs))
	for _, f := range spec.Inputs {
		v, given := data[f.Name]
		if !given {
			if f.Required {
				return nil, inputError(f.Name + " is required")
			}
			out[f.Name] = f.Default
			continue
		}
		got, err := coerce(f.Name, f.Type, v, fromQuery)
		if err != nil {
			return nil, err
		}
		out[f.Name] = got
	}
	return json.Marshal(out)
}

// splitTop splits text at sep, but not inside brackets or quotes.
func splitTop(text, sep string) []string {
	var out []string
	depth, start, quoted := 0, 0, false
	for i := 0; i < len(text); i++ {
		switch c := text[i]; {
		case c == '\'':
			quoted = !quoted
		case quoted:
		case c == '[':
			depth++
		case c == ']':
			depth--
		case depth == 0 && strings.HasPrefix(text[i:], sep):
			out = append(out, text[start:i])
			start = i + len(sep)
			i = start - 1
		}
	}
	return append(out, text[start:])
}

// coerce follows api_v1._coerce. The types are written as in GET /api/v1, for example "tuple[str, ...]".
func coerce(name, tp string, v any, fromQuery bool) (any, *OpError) {
	if tp == "Any" {
		return v, nil
	}
	if parts := splitTop(tp, " | "); len(parts) > 1 {
		for _, p := range parts {
			if p == "None" && v == nil {
				return nil, nil
			}
		}
		for _, p := range parts {
			if p == "None" {
				continue
			}
			if got, err := coerce(name, p, v, fromQuery); err == nil {
				return got, nil
			}
		}
		return nil, inputError(name + " has the wrong type")
	}
	text, isText := v.(string)
	base, inner, _ := strings.Cut(tp, "[")
	inner = strings.TrimSuffix(inner, "]")
	switch base {
	case "Literal":
		var allowed []string
		for _, a := range splitTop(inner, ", ") {
			a = strings.Trim(a, "'")
			if isText && a == text {
				return text, nil
			}
			allowed = append(allowed, a)
		}
		return nil, inputError(name + " must be one of " + strings.Join(allowed, ", "))
	case "bool":
		if fromQuery && isText {
			switch strings.ToLower(text) {
			case "true", "1":
				return true, nil
			case "false", "0":
				return false, nil
			}
		}
		if b, ok := v.(bool); ok {
			return b, nil
		}
		return nil, inputError(name + " must be true or false")
	case "int":
		if fromQuery && isText {
			if n, ok := new(big.Int).SetString(strings.TrimFunc(text, unicode.IsSpace), 10); ok {
				return json.Number(n.String()), nil
			}
		}
		if n, ok := v.(json.Number); ok && !strings.ContainsAny(n.String(), ".eE") {
			return n, nil
		}
		return nil, inputError(name + " must be a whole number")
	case "float":
		if fromQuery && isText {
			if n, err := strconv.ParseFloat(strings.TrimFunc(text, unicode.IsSpace), 64); err == nil {
				return n, nil
			}
		}
		if n, ok := v.(json.Number); ok {
			if f, err := n.Float64(); err == nil {
				return f, nil
			}
		}
		return nil, inputError(name + " must be a number")
	case "str":
		if isText {
			return text, nil
		}
		return nil, inputError(name + " must be text")
	case "list", "tuple":
		if fromQuery && isText {
			v = []any{text}
		}
		rows, ok := v.([]any)
		if !ok {
			return nil, inputError(name + " must be a list")
		}
		item := "Any"
		if inner != "" {
			item = splitTop(inner, ", ")[0]
		}
		out := make([]any, 0, len(rows))
		for _, row := range rows {
			got, err := coerce(name, item, row, fromQuery)
			if err != nil {
				return nil, err
			}
			out = append(out, got)
		}
		return out, nil
	case "dict":
		if m, ok := v.(map[string]any); ok {
			return m, nil
		}
		return nil, inputError(name + " must be an object")
	}
	return v, nil
}

// QueryData is the query of a read operation as data for BuildInput.
func QueryData(q map[string][]string) map[string]any {
	out := make(map[string]any, len(q))
	for k, vals := range q {
		if len(vals) == 1 {
			out[k] = vals[0]
			continue
		}
		rows := make([]any, len(vals))
		for i, v := range vals {
			rows[i] = v
		}
		out[k] = rows
	}
	return out
}
