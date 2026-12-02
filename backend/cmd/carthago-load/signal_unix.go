//go:build !windows

package main

import (
	"errors"
	"syscall"
)

func terminateProcess(pid int) error {
	return syscall.Kill(pid, syscall.SIGTERM)
}

func processAlive(pid int) bool {
	return errors.Is(syscall.Kill(pid, 0), nil)
}
