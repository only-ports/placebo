package main

import (
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// bindTo makes sockets leave through one interface, whatever the routes say.
func bindTo(iface string) (func(network, addr string, c syscall.RawConn) error, error) {
	if _, err := net.InterfaceByName(iface); err != nil {
		return nil, err
	}
	return func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) { serr = unix.BindToDevice(int(fd), iface) }); err != nil {
			return err
		}
		return serr
	}, nil
}
