package main

import (
	"math/bits"
	"net"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

// bindTo makes sockets leave through one interface, whatever the routes say.
func bindTo(iface string) (func(network, addr string, c syscall.RawConn) error, error) {
	i, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, err
	}
	const unicastIF = 31 // IP_UNICAST_IF and IPV6_UNICAST_IF
	return func(network, _ string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) {
			if strings.HasSuffix(network, "6") {
				serr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, unicastIF, i.Index)
			} else { // here the index is in network byte order
				serr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, unicastIF, int(bits.ReverseBytes32(uint32(i.Index))))
			}
		})
		if err != nil {
			return err
		}
		return serr
	}, nil
}
