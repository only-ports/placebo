package placebo

import (
	"sync"
	"time"

	quic "github.com/only-ports/placebo/internal/uquic"
)

// A new TCP connection needs some round trips to get up to speed. When a big transfer
// moves to one, the old stream goes on at full speed with what comes next, while the new
// one begins with what comes after that. The receiver reads the old one to its end first,
// so nothing gets mixed up, and nobody notices the change. One at a time in a connection is
// enough: while it moves, the others keep the line full.
const (
	overlapRounds = 4       // round trips, then the new one does the most of it
	overlapMost   = 8 << 20 // bytes, they wait in memory
	overlapFrom   = 1 << 20 // bytes that a direction has sent before, or there is nothing to keep up
)

// overlap is what an old pipe should still carry.
type overlap struct {
	size int
	line any // the connection of the pipe
}

var overlapping sync.Map // of the connections where one goes on

func overlapFor(p pipe) overlap {
	l, ok := p.(interface {
		line() (conn any, speed float64, rtt time.Duration)
	})
	if !ok {
		return overlap{}
	}
	if _, isQUIC := p.(interface{ connection() *quic.Conn }); isQUIC && !kernelHasBBR() {
		return overlap{} // the usual TCP takes the queue that both make for the end of the line, and stays slow for seconds
	}
	conn, speed, rtt := l.line()
	return overlap{min(int(speed*rtt.Seconds()*overlapRounds), overlapMost), conn}
}

// begin returns how much it is, which is nothing while another one goes on there.
func (o overlap) begin() int {
	if o.size <= 0 {
		return 0
	}
	if _, busy := overlapping.LoadOrStore(o.line, true); busy {
		return 0
	}
	return o.size
}

func (o overlap) end() { overlapping.Delete(o.line) }

// tail is what the old stream still has to carry.
type tail struct {
	mu     sync.Mutex
	more   *sync.Cond
	queue  []tailPiece
	closed bool
	err    error
	done   chan struct{} // closed when all of it has gone, or nothing more can
}

type tailPiece struct {
	b *[]byte // of sendBuffers
	n int     // of data in it
}

// newTail sends what is put into it, and then that the rest is elsewhere.
func newTail(to sender, o overlap, after func()) *tail {
	t := &tail{done: make(chan struct{})}
	t.more = sync.NewCond(&t.mu)
	go func() {
		defer close(t.done)
		defer o.end()
		w := &frameWriter{to: to, sent: paddedFrames}
		for {
			p, ok := t.next()
			if !ok {
				break
			}
			_, err := w.sendInPlace((*p.b)[:headroom+p.n])
			sendBuffers.Put(p.b)
			if err != nil {
				t.fail(err)
				return
			}
		}
		if err := w.control(controlMoved); err != nil {
			t.fail(err)
			return
		}
		_ = to.CloseWrite()
		if after != nil {
			after()
		}
	}()
	return t
}

// put takes a copy of b[headroom:].
func (t *tail) put(b []byte) error {
	if t.join(b[headroom:]) {
		return nil
	}
	c := sendBuffers.Get().(*[]byte)
	n := copy((*c)[headroom:], b[headroom:])
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.err != nil {
		sendBuffers.Put(c)
		return t.err
	}
	t.queue = append(t.queue, tailPiece{c, n})
	t.more.Signal()
	return nil
}

// join adds small data to the last piece if that still waits and has room.
func (t *tail) join(data []byte) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.queue) == 0 || t.err != nil {
		return false
	}
	last := &t.queue[len(t.queue)-1]
	if room := (*last.b)[headroom+last.n:]; len(room) >= len(data) {
		last.n += copy(room, data)
		return true
	}
	return false
}

func (t *tail) next() (tailPiece, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for len(t.queue) == 0 && !t.closed {
		t.more.Wait()
	}
	if len(t.queue) == 0 {
		return tailPiece{}, false
	}
	p := t.queue[0]
	t.queue[0] = tailPiece{}
	t.queue = t.queue[1:]
	return p, true
}

// end tells that there is nothing more for the old stream.
func (t *tail) end() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.closed = true
	t.more.Signal()
}

func (t *tail) fail(err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.err = err
	for _, p := range t.queue {
		sendBuffers.Put(p.b)
	}
	t.queue = nil
}
