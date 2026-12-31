//go:build !linux

package placebo

import (
	"net"
	"syscall"
)

func useBBR(_, _ string, _ syscall.RawConn) error { return nil }

var kernelHasBBR = func() bool { return false }

var kernelHolds = func() float64 { return 0 }

func tune(net.Conn) {}

var isProcessorBusy = func() bool { return false }
