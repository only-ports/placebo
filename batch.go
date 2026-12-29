package placebo

import (
	"net"
	"sync"
)

// batchConn is the connection under TLS. It joins the records of one batch into one
// system call and reads many of them at once: calls, and the packets that small writes
// make, cost more than encryption.
type batchConn struct {
	net.Conn

	mu     sync.Mutex
	corked bool
	out    []byte

	in   *[]byte // from readBuffers, only while something is left in it
	r, w int     // what is left
}

const readAhead = 128 << 10

var readBuffers = sync.Pool{New: func() any { b := make([]byte, readAhead); return &b }}

// cork holds writes back until uncork.
func (c *batchConn) cork() {
	c.mu.Lock()
	c.corked = true
	c.mu.Unlock()
}

func (c *batchConn) uncork() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.corked = false
	if len(c.out) == 0 {
		return nil
	}
	_, err := c.Conn.Write(c.out)
	c.out = c.out[:0]
	return err
}

func (c *batchConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.corked {
		c.out = append(c.out, p...)
		return len(p), nil
	}
	return c.Conn.Write(p)
}

// Read is for one reader at a time, which is TLS.
func (c *batchConn) Read(p []byte) (int, error) {
	if c.in == nil {
		b, n, err := readPooled(c.Conn)
		if n == 0 {
			return 0, err
		}
		c.in, c.r, c.w = b, 0, n
	}
	n := copy(p, (*c.in)[c.r:c.w])
	if c.r += n; c.r == c.w {
		readBuffers.Put(c.in)
		c.in = nil
	}
	return n, nil
}

func readPlain(c net.Conn) (*[]byte, int, error) {
	b := readBuffers.Get().(*[]byte)
	n, err := c.Read(*b)
	if n == 0 {
		readBuffers.Put(b)
		return nil, 0, err
	}
	return b, n, nil
}
