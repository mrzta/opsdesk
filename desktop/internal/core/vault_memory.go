//go:build !windows

package core

import "sync"

type memoryVault struct {
	mu     sync.Mutex
	tokens map[string]string
}

// NewVault returns the non-Windows stand-in: tokens live only in memory.
func NewVault() Vault {
	return &memoryVault{tokens: make(map[string]string)}
}

func (v *memoryVault) Load(address string) (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.tokens[vaultTarget(address)], nil
}

func (v *memoryVault) Save(address, token string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.tokens[vaultTarget(address)] = token
	return nil
}

func (v *memoryVault) Delete(address string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	delete(v.tokens, vaultTarget(address))
	return nil
}
