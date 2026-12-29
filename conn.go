package placebo

import (
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

type endpoint struct{ network, address string }

func (e endpoint) Network() string { return e.network }
func (e endpoint) String() string  { return e.address }

// conn makes a net.Conn of a stream. Reading goes through a goroutine because a
// body of HTTP/2 can not be interrupted by a deadline without losing the stream.
type conn struct {
	s      *stream
	udp    bool
	way    datagramWay // only for UDP
	remote net.Addr

	reading  sync.Mutex  // one reader at a time
	pending  chan result // of reading into buf
	waiting  bool        // for pending
	buf      []byte
	rest     []byte // of buf, not given out yet
	readErr  error
	readTime deadline

	writing   sync.Mutex // one writer at a time
	writeTime deadline

	closing sync.Once
	closed  chan struct{}
	linger  atomic.Int64 // time.Duration
}

const (
	closeLinger  = 30 * time.Second // for what was written before Close to arrive
	closeDiscard = 64 << 10         // bytes nobody will read: more of them means a download was cut
)

type result struct {
	n   int
	err error
}

func newConn(s *stream, r request) *conn {
	c := &conn{s: s, udp: r.kind == kindUDP, remote: endpoint{r.network(), r.address()},
		pending: make(chan result, 1), closed: make(chan struct{})}
	c.linger.Store(int64(closeLinger))
	if c.udp {
		c.way = datagramsOf(s.flow, s.pipes[0])
	}
	return c
}

func (c *conn) LocalAddr() net.Addr  { return c.s.local }
func (c *conn) RemoteAddr() net.Addr { return c.remote }
func (c *conn) CloseWrite() error    { return c.s.CloseWrite() }

// SetLinger is like the one of net.TCPConn: with zero Close drops what is on the way
// and the address sees a break instead of the end of data.
func (c *conn) SetLinger(seconds int) error {
	d := closeLinger
	if seconds >= 0 {
		d = time.Duration(seconds) * time.Second
	}
	c.linger.Store(int64(d))
	return nil
}

// Close returns at once. What was written before is still delivered.
func (c *conn) Close() error {
	c.closing.Do(func() {
		close(c.closed)
		wait := time.Duration(c.linger.Load())
		if wait == 0 {
			c.s.Close()
			return
		}
		_ = c.s.CloseWrite()
		go c.finish(wait)
	})
	return nil
}

// finish waits until the server ends the stream: then it has got everything.
func (c *conn) finish(wait time.Duration) {
	defer c.s.Close()
	defer time.AfterFunc(wait, func() { c.s.Close() }).Stop()
	c.reading.Lock()
	defer c.reading.Unlock()
	if c.waiting {
		if r := <-c.pending; r.err != nil {
			return
		}
	}
	if c.readErr != nil {
		return
	}
	if !c.udp {
		_, _ = io.CopyN(io.Discard, &c.s.in, closeDiscard)
		return
	}
	buf := make([]byte, maxFrameData)
	for left := closeDiscard; left > 0; {
		n, err := c.way.readDatagram(buf)
		if err != nil {
			return
		}
		left -= n + 1
	}
}

func (c *conn) SetDeadline(t time.Time) error {
	c.readTime.set(t)
	c.writeTime.set(t)
	return nil
}

func (c *conn) SetReadDeadline(t time.Time) error {
	c.readTime.set(t)
	return nil
}

func (c *conn) SetWriteDeadline(t time.Time) error {
	c.writeTime.set(t)
	return nil
}

func (c *conn) Read(p []byte) (int, error) {
	c.reading.Lock()
	defer c.reading.Unlock()
	if over(c.closed) {
		return 0, net.ErrClosed
	}
	if over(c.readTime.wait()) {
		return 0, os.ErrDeadlineExceeded
	}
	if len(p) == 0 && !c.udp {
		return 0, nil
	}
	if len(c.rest) == 0 {
		if c.readErr != nil {
			return 0, c.readErr
		}
		if err := c.fill(); err != nil {
			return 0, err
		}
	}
	n := copy(p, c.rest)
	c.rest = c.rest[n:]
	if c.udp {
		c.rest = nil
	}
	return n, nil
}

// fill gets more data into rest. An empty datagram leaves it empty without an error.
func (c *conn) fill() error {
	if !c.waiting {
		c.waiting = true
		if c.buf == nil {
			c.buf = make([]byte, maxFrameData)
		}
		go func() {
			read := c.s.in.Read
			if c.udp {
				read = c.way.readDatagram
			}
			n, err := read(c.buf)
			c.pending <- result{n, err}
		}()
	}
	select {
	case r := <-c.pending:
		c.waiting = false
		c.rest, c.readErr = c.buf[:r.n], r.err
		if r.n == 0 {
			return r.err
		}
		return nil
	case <-c.readTime.wait():
		return os.ErrDeadlineExceeded
	case <-c.closed:
		return net.ErrClosed
	}
}

func (c *conn) Write(p []byte) (int, error) {
	c.writing.Lock()
	defer c.writing.Unlock()
	if over(c.closed) {
		return 0, net.ErrClosed
	}
	late := c.writeTime.wait()
	if over(late) {
		return 0, os.ErrDeadlineExceeded
	}
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-late:
			c.s.Close()
		case <-done:
		}
	}()
	write := c.s.out.Write
	if c.udp {
		write = c.way.writeDatagram
	}
	n, err := write(p)
	switch {
	case err == nil:
	case over(late):
		err = os.ErrDeadlineExceeded
	case over(c.closed):
		err = net.ErrClosed
	}
	return n, err
}

// deadline has a channel that is closed when the time has come.
type deadline struct {
	mu    sync.Mutex
	timer *time.Timer
	late  chan struct{}
}

func (d *deadline) wait() <-chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.late == nil {
		d.late = make(chan struct{})
	}
	return d.late
}

func (d *deadline) set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.timer != nil && !d.timer.Stop() {
		<-d.late // the timer is closing it right now
	}
	d.timer = nil
	if d.late == nil || over(d.late) {
		d.late = make(chan struct{})
	}
	late := d.late
	switch left := time.Until(t); {
	case t.IsZero():
	case left > 0:
		d.timer = time.AfterFunc(left, func() { close(late) })
	default:
		close(late)
	}
}

func over(late <-chan struct{}) bool {
	select {
	case <-late:
		return true
	default:
		return false
	}
}
