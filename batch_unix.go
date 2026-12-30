//go:build unix

package placebo

import (
	"io"
	"net"
	"sync"
	"syscall"
)

// readPooled reads into a buffer from a pool, after its first skip bytes. It waits for data
// without holding a buffer: most connections are silent most of the time. before may be nil,
// it is called with the socket before every try. It returns no buffer without data.
func readPooled(c net.Conn, pool *sync.Pool, skip int, before func(fd uintptr)) (b *[]byte, n int, err error) {
	s := socketOf(c)
	if s == nil {
		return readPlain(c, pool, skip)
	}
	raw, err := s.SyscallConn()
	if err != nil {
		return readPlain(c, pool, skip)
	}
	var rerr error
	err = raw.Read(func(fd uintptr) bool {
		if before != nil {
			before(fd)
		}
		b = pool.Get().(*[]byte)
		for {
			n, rerr = syscall.Read(int(fd), (*b)[skip:])
			if rerr != syscall.EINTR {
				break
			}
		}
		if n > 0 {
			return true
		}
		pool.Put(b)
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

// socketOf returns what can be read past the methods of a connection, or nil. A type that has a socket inside may do
// something in Read, and then its method SyscallConn is only borrowed. See ServerConfig.Dial.
func socketOf(c net.Conn) syscall.Conn {
	switch c := c.(type) {
	case *net.TCPConn:
		return c
	case *net.UnixConn:
		return c
	case interface{ Socket() net.Conn }:
		if inside := c.Socket(); inside != nil {
			return socketOf(inside)
		}
	}
	return nil
}

// fill reads what is there. TLS can do nothing with a part of a record, so the kernel is
// asked not to wake us up for each packet of it.
func (c *batchConn) fill() (*[]byte, int, error) {
	return readPooled(c.Conn, &readBuffers, 0, func(fd uintptr) { c.expect(fd, c.records.left) })
}
