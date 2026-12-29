package placebo

import "golang.org/x/sys/unix"

// expect asks the kernel to wait until so many bytes are there, or the end.
func (c *batchConn) expect(fd uintptr, n int) {
	if n < 4<<10 { // not worth a call
		n = 1
	}
	if n != c.atLeast && (n > 1 || c.atLeast > 1) {
		_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVLOWAT, n)
		c.atLeast = n
	}
}
