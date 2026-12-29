//go:build !darwin && !linux && !windows

package main

import (
	"errors"
	"syscall"
)

func bindTo(string) (func(network, addr string, c syscall.RawConn) error, error) {
	return nil, errors.New("--interface does not work on this system")
}
