//go:build unix

package placebo

import (
	"io"
	"net"
	"syscall"
)

// fill waits for data without holding a buffer: most connections are silent most of the
// time. TLS can do nothing with a part of a record, so the kernel is asked not to wake
// us up for each packet of it.
func (c *batchConn) fill() (*[]byte, int, error) {
	if s, ok := c.Conn.(syscall.Conn); ok {
		if raw, err := s.SyscallConn(); err == nil {
			var b *[]byte
			var n int
			var rerr error
			err := raw.Read(func(fd uintptr) bool {
				c.expect(fd, c.records.left)
				b = readBuffers.Get().(*[]byte)
				for {
					n, rerr = syscall.Read(int(fd), *b)
					if rerr != syscall.EINTR {
						break
					}
				}
				if n > 0 {
					return true
				}
				readBuffers.Put(b)
				b = nil
				return rerr != syscall.EAGAIN
			})
			switch {
			case err != nil:
				return nil, 0, err
			case b != nil:
				return b, n, nil
			case rerr != nil:
				return nil, 0, &net.OpError{Op: "read", Net: "tcp", Source: c.LocalAddr(), Addr: c.RemoteAddr(), Err: rerr}
			}
			return nil, 0, io.EOF
		}
	}
	return readPlain(c.Conn)
}
