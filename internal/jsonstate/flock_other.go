//go:build !unix

package jsonstate

import "os"

func flock(*os.File) error { return nil } // development only: the server runs on Linux
