package main

import (
	"os"

	"wintray/internal/ui"
	"wintray/internal/winupd"
)

func main() {
	args := os.Args[1:]
	if len(args) > 0 && args[0] == winupd.ReadWorkerArg {
		if len(args) != 1 || winupd.RunReadWorker() != nil {
			os.Exit(1)
		}
		return
	}
	ui.Run()
}
