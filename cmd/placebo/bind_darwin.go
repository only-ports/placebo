package main

import (
	"net"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// bindTo makes sockets leave through one interface, whatever the routes say.
func bindTo(iface string) (func(network, addr string, c syscall.RawConn) error, error) {
	i, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, err
	}
	return func(network, _ string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) {
			if strings.HasSuffix(network, "6") {
				serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, i.Index)
			} else {
				serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, i.Index)
			}
		})
		if err != nil {
			return err
		}
		return serr
	}, nil
}
