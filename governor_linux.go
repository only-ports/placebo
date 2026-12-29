package placebo

import (
	"net"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type kernelLine struct{ raw syscall.RawConn }

// newGovernor returns nil if the kernel does not tell what it needs.
func newGovernor(c net.Conn) *governor {
	s, ok := c.(syscall.Conn)
	if !ok {
		return nil
	}
	raw, err := s.SyscallConn()
	if err != nil {
		return nil
	}
	k := kernelLine{raw}
	if _, ok := k.measure(); !ok {
		return nil
	}
	return &governor{line: k}
}

func (k kernelLine) waiting() int64 {
	n := 0
	_ = k.raw.Control(func(fd uintptr) { n, _ = unix.IoctlGetInt(int(fd), unix.SIOCOUTQ) })
	return int64(n)
}

func (k kernelLine) measure() (lineState, bool) {
	var info *unix.TCPInfo
	var ierr error
	err := k.raw.Control(func(fd uintptr) { info, ierr = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO) })
	if err != nil || ierr != nil || info.Min_rtt == 0 || info.Min_rtt == ^uint32(0) {
		return lineState{}, err == nil && ierr == nil
	}
	return lineState{acked: info.Bytes_acked, minRTT: time.Duration(info.Min_rtt) * time.Microsecond}, true
}
