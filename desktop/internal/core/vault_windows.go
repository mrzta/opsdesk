//go:build windows

package core

import (
	"errors"
	"runtime"
	"syscall"
	"unsafe"

	"wintray/brand"
)

var (
	advapi32        = syscall.NewLazyDLL("advapi32.dll")
	procCredWriteW  = advapi32.NewProc("CredWriteW")
	procCredReadW   = advapi32.NewProc("CredReadW")
	procCredDeleteW = advapi32.NewProc("CredDeleteW")
	procCredFree    = advapi32.NewProc("CredFree")
)

const (
	credTypeGeneric  = 1
	credPersistLocal = 2 // stays across sign-outs on this computer
	credMaxBlobBytes = 5 * 1024
	errNotFoundNo    = syscall.Errno(1168) // ERROR_NOT_FOUND
)

// CREDENTIALW from wincred.h (64-bit layout).
type credential struct {
	Flags              uint32
	Type               uint32
	TargetName         *uint16
	Comment            *uint16
	LastWritten        syscall.Filetime
	CredentialBlobSize uint32
	CredentialBlob     *byte
	Persist            uint32
	AttributeCount     uint32
	Attributes         uintptr
	TargetAlias        *uint16
	UserName           *uint16
}

type windowsVault struct{}

// NewVault returns the Windows Credential Manager store.
func NewVault() Vault { return &windowsVault{} }

func (v *windowsVault) Save(address, token string) error {
	target, err := syscall.UTF16PtrFromString(vaultTarget(address))
	if err != nil {
		return errors.New("The server address cannot be used to save the token.")
	}
	user, err := syscall.UTF16PtrFromString(brand.This.Name)
	if err != nil {
		return errors.New("Could not save the token.")
	}
	if token == "" || len(token) > credMaxBlobBytes {
		return errors.New("The token is empty or too long to save.")
	}
	blob := []byte(token)
	cred := credential{
		Type:               credTypeGeneric,
		TargetName:         target,
		CredentialBlobSize: uint32(len(blob)),
		CredentialBlob:     &blob[0],
		Persist:            credPersistLocal,
		UserName:           user,
	}
	r1, _, callErr := procCredWriteW.Call(uintptr(unsafe.Pointer(&cred)), 0)
	runtime.KeepAlive(target)
	runtime.KeepAlive(user)
	runtime.KeepAlive(blob)
	runtime.KeepAlive(&cred)
	if r1 == 0 {
		_ = callErr
		return errors.New("Could not save the token in Windows Credential Manager.")
	}
	return nil
}

func (v *windowsVault) Load(address string) (string, error) {
	target, err := syscall.UTF16PtrFromString(vaultTarget(address))
	if err != nil {
		return "", errors.New("The server address cannot be used to find the token.")
	}
	var pcred *credential
	r1, _, callErr := procCredReadW.Call(
		uintptr(unsafe.Pointer(target)),
		uintptr(credTypeGeneric),
		0,
		uintptr(unsafe.Pointer(&pcred)),
	)
	runtime.KeepAlive(target)
	if r1 == 0 {
		if callErr == errNotFoundNo {
			return "", nil
		}
		return "", errors.New("Could not read the token from Windows Credential Manager.")
	}
	if pcred == nil {
		return "", nil
	}
	defer procCredFree.Call(uintptr(unsafe.Pointer(pcred)))
	if pcred.CredentialBlob == nil || pcred.CredentialBlobSize == 0 {
		return "", nil
	}
	if pcred.CredentialBlobSize > credMaxBlobBytes {
		return "", errors.New("The saved token is too large to read.")
	}
	raw := unsafe.Slice(pcred.CredentialBlob, int(pcred.CredentialBlobSize))
	return string(append([]byte(nil), raw...)), nil
}

func (v *windowsVault) Delete(address string) error {
	target, err := syscall.UTF16PtrFromString(vaultTarget(address))
	if err != nil {
		return errors.New("The server address cannot be used to delete the token.")
	}
	r1, _, callErr := procCredDeleteW.Call(
		uintptr(unsafe.Pointer(target)),
		uintptr(credTypeGeneric),
		0,
	)
	runtime.KeepAlive(target)
	if r1 == 0 && callErr != errNotFoundNo {
		return errors.New("Could not delete the token from Windows Credential Manager.")
	}
	return nil
}
