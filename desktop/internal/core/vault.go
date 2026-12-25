package core

import "wintray/brand"

// Vault keeps the app token out of the settings file: Windows Credential Manager on
// Windows, an in-memory store everywhere else (tests). Load returns "", nil when there is
// no saved token for that address.
type Vault interface {
	Load(address string) (string, error)
	Save(address, token string) error
	Delete(address string) error
}

func vaultTarget(address string) string {
	if _, host, port, err := normalizeAddress(address); err == nil {
		if port != "" && port != "443" {
			return brand.This.Vault + "/" + host + ":" + port
		}
		return brand.This.Vault + "/" + host
	}
	return brand.This.Vault + "/" + address
}
