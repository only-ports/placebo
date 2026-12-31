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
	if _, ok := k.look(); !ok {
		return nil
	}
	return &governor{line: k}
}

func (k kernelLine) restart() {
	_ = k.raw.Control(func(fd uintptr) {
		b, err := unix.GetsockoptTCPCCBBRInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_CC_INFO)
		if err != nil || b.Pacing_gain > 2<<8 { // it is still looking
			return
		}
		if name, err := unix.GetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION); err != nil || name != "bbr" {
			return
		}
		if unix.SetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION, "reno") == nil { // every kernel has it
			_ = unix.SetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION, "bbr")
		}
	})
}

func (k kernelLine) pace(speed float64) {
	limit := -1
	if speed > 0 {
		limit = int(min(speed, 1<<31-1))
	}
	_ = k.raw.Control(func(fd uintptr) { _ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MAX_PACING_RATE, limit) })
}

func (k kernelLine) look() (lineState, bool) {
	var i *unix.TCPInfo
	var ierr error
	err := k.raw.Control(func(fd uintptr) { i, ierr = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO) })
	if err != nil || ierr != nil {
		return lineState{}, false
	}
	if i.Min_rtt == ^uint32(0) { // nothing has been measured yet
		i.Min_rtt = 0
	}
	onTheWay := max(0, int64(i.Unacked)+int64(i.Retrans)-int64(i.Sacked)-int64(i.Lost))
	return lineState{waiting: onTheWay*int64(i.Snd_mss) + int64(i.Notsent_bytes), delivered: uint64(i.Delivered) * uint64(i.Snd_mss),
		minRTT: time.Duration(i.Min_rtt) * time.Microsecond, rtt: time.Duration(i.Rtt) * time.Microsecond, packets: i.Data_segs_out, busy: time.Duration(i.Busy_time) * time.Microsecond, repeated: i.Total_retrans}, true
}
