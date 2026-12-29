//go:build !linux

package placebo

import (
	"net"
	"syscall"
)

func useBBR(_, _ string, _ syscall.RawConn) error { return nil }

func tune(net.Conn) {}
