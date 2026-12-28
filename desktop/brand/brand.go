// Package brand is the only place that knows the product's name. Everything comes from
// brand.json, fixed when the program is built: nothing on the PC or the server can change it.
package brand

import (
	"bytes"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"strings"
)

// Brand is brand.json. It holds names and looks only, never a security choice.
type Brand struct {
	Name          string `json:"name"`      // short name in menus and texts
	Full          string `json:"full_name"` // installer, About, Installed apps
	Publisher     string `json:"publisher"`
	Support       string `json:"support"` // https link, may be empty
	Accent        string `json:"accent"`  // #rrggbb
	ID            string `json:"id"`      // lower case, for temporary file names
	Env           string `json:"env"`     // prefix of the app's own environment variables
	UpdateID      string `json:"update_id"`
	UpgradeCode   string `json:"upgrade_code"` // the installer's fixed GUID, every brand its own
	Tray          string `json:"tray"`
	Exe           string `json:"exe"`
	Vault         string `json:"vault"`
	Folder        string `json:"folder"`
	Registry      string `json:"registry"`
	RunValue      string `json:"run_value"`
	Shortcut      string `json:"shortcut"`
	Service       string `json:"service"`
	ServiceExe    string `json:"service_exe"`
	ServiceFolder string `json:"service_folder"`
	Adapter       string `json:"adapter"`
	Pipe          string `json:"pipe"`
}

//go:embed brand.json
var file []byte

// built is another brand.json in base64, set by build.sh for a build with its own brand.
var built string

// This is the brand of this program.
var This = load()

// MSI is the file name of the installer of one version.
func (b Brand) MSI(version string) string {
	return strings.ReplaceAll(b.Full, " ", "-") + "-" + version + "-x64.msi"
}

func load() Brand {
	data := file
	if built != "" {
		var err error
		if data, err = base64.StdEncoding.DecodeString(built); err != nil {
			panic("brand: " + err.Error())
		}
	}
	b, err := Parse(data)
	if err != nil {
		panic(err)
	}
	return b
}

var (
	plain   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}$`)
	support = regexp.MustCompile(`^(https://[A-Za-z0-9.-]+(/[A-Za-z0-9._/-]*)?)?$`)
	accent  = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)
	word    = regexp.MustCompile(`^[A-Za-z0-9]+$`)
	guid    = regexp.MustCompile(`^[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}$`)
)

// Parse checks a brand.json. Names end up in paths, registry keys and service names, so only
// plain letters, digits, spaces, dots, dashes and underscores are accepted.
func Parse(data []byte) (Brand, error) {
	var b Brand
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&b); err != nil {
		return b, fmt.Errorf("brand.json: %w", err)
	}
	v := reflect.ValueOf(b)
	for i := range v.NumField() {
		name, value := v.Type().Field(i).Tag.Get("json"), v.Field(i).String()
		ok := plain.MatchString(value) && !strings.HasSuffix(value, ".") && !strings.HasSuffix(value, " ")
		switch name {
		case "support":
			ok = support.MatchString(value)
		case "accent":
			ok = accent.MatchString(value)
		case "upgrade_code":
			ok = guid.MatchString(value)
		case "service", "pipe", "env", "id":
			ok = word.MatchString(value)
		case "exe", "service_exe":
			ok = ok && strings.HasSuffix(value, ".exe")
		case "adapter":
			ok = ok && len(value) <= 32
		}
		if !ok {
			return b, fmt.Errorf("brand.json: %q is missing or not usable", name)
		}
	}
	return b, nil
}
