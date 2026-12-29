package main

import (
	"net"
	"strings"

	"golang.org/x/sys/unix"
)

// sendsWithBBR asks the kernel what the connections of a listener will use.
func sendsWithBBR(ln net.Listener) bool {
	t, ok := ln.(*net.TCPListener)
	if !ok {
		return false
	}
	raw, err := t.SyscallConn()
	if err != nil {
		return false
	}
	var name string
	_ = raw.Control(func(fd uintptr) { name, _ = unix.GetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION) })
	return strings.HasPrefix(name, "bbr")
}
