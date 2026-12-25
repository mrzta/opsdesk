package toast

import (
	"errors"
	"regexp"
	"strings"
	"unicode"
)

var schemeForm = regexp.MustCompile(`^[a-z][a-z0-9.+-]{2,38}$`)

// Writing these under HKCU\Software\Classes would take them over for the user.
var takenSchemes = map[string]bool{
	"http": true, "https": true, "file": true, "ftp": true, "mailto": true, "tel": true,
	"ms-settings": true, "shell": true, "search-ms": true,
}

// checkID guards the registry path made from the ID.
func checkID(app App) error {
	if app.ID == "" || len(app.ID) > 128 || strings.ContainsRune(app.ID, '\\') ||
		strings.IndexFunc(app.ID, unicode.IsControl) >= 0 {
		return errors.New("notifications: the app id is not usable")
	}
	return nil
}

func checkScheme(app App) error {
	if !schemeForm.MatchString(app.Scheme) || takenSchemes[app.Scheme] {
		return errors.New("notifications: the address scheme is not usable")
	}
	return nil
}

// openCommand is what Windows runs for the scheme.
func openCommand(exe string) string { return `"` + exe + `" "%1"` }
