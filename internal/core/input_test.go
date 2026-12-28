package core

import (
	"net/url"
	"testing"
)

func TestBuildInputLikePython(t *testing.T) {
	spec := Spec{ID: "x.y", Inputs: []FieldDesc{
		{Name: "name", Type: "str", Required: true},
		{Name: "on", Type: "bool", Default: true},
		{Name: "days", Type: "int", Default: 90},
		{Name: "now", Type: "float | None"},
		{Name: "names", Type: "tuple[str, ...]", Default: []string{}},
		{Name: "kind", Type: "Literal['a', 'b']", Default: "a"},
		{Name: "more", Type: "dict[str, Any]", Default: map[string]any{}},
	}}
	for body, want := range map[string]string{
		`{"name":"x"}`:                  `{"days":90,"kind":"a","more":{},"name":"x","names":[],"now":null,"on":true}`,
		`{"name":"x","now":1,"days":7}`: `{"days":7,"kind":"a","more":{},"name":"x","names":[],"now":1,"on":true}`,
		`{}`:                            "name is required",
		`not json`:                      "name is required",
		`null`:                          "name is required",
		`[1]`:                           "The body must be a JSON object.",
		`{"z":1,"b":2}`:                 "unknown input: b, z",
		`{"name":null}`:                 "name must be text",
		`{"name":"x","on":"true"}`:      "on must be true or false",
		`{"name":"x","days":1.0}`:       "days must be a whole number",
		`{"name":"x","days":true}`:      "days must be a whole number",
		`{"name":"x","now":"1"}`:        "now has the wrong type",
		`{"name":"x","names":"x"}`:      "names must be a list",
		`{"name":"x","names":["x",1]}`:  "names must be text",
		`{"name":"x","kind":"c"}`:       "kind must be one of a, b",
		`{"name":"x","more":[]}`:        "more must be an object",
	} {
		got := ""
		data, err := DecodeBody([]byte(body))
		if err == nil {
			raw, e := BuildInput(spec, data, false)
			got, err = string(raw), e
		}
		if err != nil {
			got = err.Error()
		}
		if got != want {
			t.Errorf("%s\n got %s\nwant %s", body, got, want)
		}
	}
	q, _ := url.ParseQuery("name=x&on=0&days=+7&now=2.5&names=a")
	raw, err := BuildInput(spec, QueryData(q), true)
	if err != nil || string(raw) != `{"days":7,"kind":"a","more":{},"name":"x","names":["a"],"now":2.5,"on":false}` {
		t.Fatalf("%s %v", raw, err)
	}
}
