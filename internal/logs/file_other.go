//go:build !unix

package logs

import "os"

func openPlain(path string) (*os.File, error) { return os.Open(path) }

func fileID(os.FileInfo) string { return "0" } // development only: the server runs on Linux
