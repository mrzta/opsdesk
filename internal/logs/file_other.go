//go:build !unix

package logs

import "os"

func openPlain(path string) (*os.File, error) { return os.Open(path) }

func fileID(os.FileInfo) string { return "0" } // development only: the server runs on Linux

func appendSystem(path, line string) error {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err == nil {
		_, err = f.WriteString(line)
		_ = f.Close()
	}
	return err
}
