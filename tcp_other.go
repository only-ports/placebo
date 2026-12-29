//go:build !linux

package placebo

import (
	"net"
	"syscall"
)

func useBBR(_, _ string, _ syscall.RawConn) error { return nil }

var kernelHasBBR = func() bool { return false }

func tune(net.Conn) {}
