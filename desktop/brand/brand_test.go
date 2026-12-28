package brand

import (
	"bytes"
	"encoding/base64"
	"reflect"
	"testing"
)

// A build with another brand shares no name with this one, so both can live on one PC.
func TestSecondBrand(t *testing.T) {
	defer func() { built = "" }()
	other := bytes.ReplaceAll(file, []byte(This.Name), []byte("Acme"))
	other = bytes.ReplaceAll(other, []byte(This.ID), []byte("acme"))
	other = bytes.ReplaceAll(other, []byte(This.Env), []byte("ACME"))
	other = bytes.ReplaceAll(other, []byte(This.UpgradeCode), []byte("00000000-0000-4000-8000-000000000001"))
	built = base64.StdEncoding.EncodeToString(other)
	a, b := reflect.ValueOf(This), reflect.ValueOf(load())
	for i := range a.NumField() {
		name := a.Type().Field(i).Name
		if name != "Support" && name != "Accent" && a.Field(i).String() == b.Field(i).String() {
			t.Errorf("both brands use %s %q", name, a.Field(i))
		}
	}
}
