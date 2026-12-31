package placebo

import (
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// useBBR helps on long lossy routes. It stays off where the kernel does not offer it.
func useBBR(_, _ string, c syscall.RawConn) error {
	return c.Control(func(fd uintptr) {
		_ = unix.SetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION, "bbr")
	})
}

// kernelHasBBR tells whether TCP can send well where packets are lost. Without that big
// transfers are better off in QUIC, whatever they cost there.
var kernelHasBBR = sync.OnceValue(func() bool {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return false
	}
	defer unix.Close(fd)
	return unix.SetsockoptString(fd, unix.IPPROTO_TCP, unix.TCP_CONGESTION, "bbr") == nil
})

// kernelHolds is how many bytes a TCP connection can have on its way: what waits for an
// acknowledgement takes up a buffer, and more than the data itself.
var kernelHolds = sync.OnceValue(func() float64 {
	if fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0); err == nil {
		defer unix.Close(fd)
		if unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUFFORCE, sendBuffer) == nil {
			return othersHold
		}
	}
	most := 4 << 20 // of a buffer, usual in Linux
	if b, err := os.ReadFile("/proc/sys/net/ipv4/tcp_wmem"); err == nil {
		if f := strings.Fields(string(b)); len(f) == 3 {
			if n, err := strconv.Atoi(f[2]); err == nil {
				most = n
			}
		}
	}
	return min(0.7*float64(most), othersHold)
})

const (
	// sendBuffer is enough for 700 Mbit/s over 100 ms. Only a program with the rights of an administrator may have more
	// than the system gives by itself. It takes no memory before something is on the way.
	sendBuffer = 8 << 20
	// othersHold is what the usual receiver has room for: more on the way does not help.
	othersHold = 3.6 * (1 << 20)
)

// maxUnsent is how much may wait in the kernel behind what is already on its way.
const maxUnsent = 64 << 10

// maxSilence is how long the kernel waits for a client that has vanished. The usual
// quarter of an hour would keep its streams open all that time.
const maxSilence = 30 * time.Second

// tune keeps megabytes of a download from standing in front of a call in
// the same connection, and forgets clients that have vanished. Accepted connections
// do not inherit this from a listener. A wrapped connection has to show the one inside
// by a method NetConn.
func tune(c net.Conn) {
	for {
		inside, ok := c.(interface{ NetConn() net.Conn }) // like tls.Conn
		if !ok {
			break
		}
		c = inside.NetConn()
	}
	t, ok := c.(*net.TCPConn)
	if !ok {
		return
	}
	if raw, err := t.SyscallConn(); err == nil {
		_ = raw.Control(func(fd uintptr) {
			_ = unix.SetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION, "bbr")
			_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUFFORCE, sendBuffer)
			_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, maxUnsent)
			_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT, int(maxSilence.Milliseconds()))
		})
	}
}
