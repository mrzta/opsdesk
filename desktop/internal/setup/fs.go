package setup

import (
	"errors"
	"os"
)

// OSFS is the real file system.
type OSFS struct{}

func (OSFS) Remove(name string) error {
	if err := os.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (o OSFS) RemoveDir(name string) error { return o.Remove(name) }

func (OSFS) Exists(name string) bool {
	_, err := os.Lstat(name)
	return err == nil
}

func (OSFS) IsLink(name string) bool { return isReparsePoint(name) }

func (OSFS) ReadDirNames(name string) ([]string, error) {
	entries, err := os.ReadDir(name)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names, nil
}
