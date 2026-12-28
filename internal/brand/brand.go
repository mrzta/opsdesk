// Package brand loads the product name from desktop/brand/brand.json,
// matching opsdesk/brand.py.
package brand

import (
	"encoding/json"
	"os"
	"path/filepath"
)

const DefaultAppName = "OpsDesk VPN"

type brandFile struct {
	FullName string `json:"full_name"`
}

// LoadAppName reads desktop/brand/brand.json under root, falling back to DefaultAppName.
func LoadAppName(root string) string {
	data, err := os.ReadFile(filepath.Join(root, "desktop", "brand", "brand.json"))
	if err != nil {
		return DefaultAppName
	}
	var bf brandFile
	if err := json.Unmarshal(data, &bf); err != nil || bf.FullName == "" {
		return DefaultAppName
	}
	return bf.FullName
}
