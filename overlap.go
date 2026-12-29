package placebo

import (
	"sync"
	"sync/atomic"
	"time"
)

// A new TCP connection needs some round trips to get up to speed. When a big transfer
// moves to one, the old stream goes on at full speed with what comes next, while the new
// one begins with what comes after that. The receiver reads the old one to its end first,
// so nothing gets mixed up, and nobody notices the change.
const (
	overlapRounds = 4       // round trips, then the new one does the most of it
	overlapMost   = 8 << 20 // bytes of all streams together, they wait in memory
	overlapLeast  = 256 << 10
	overlapFrom   = 1 << 20 // bytes that a direction has sent before, or there is nothing to keep up
)

// overlapFor returns how much the old pipe should still carry.
func overlapFor(p pipe) int {
	l, ok := p.(interface {
		line() (float64, time.Duration)
	})
	if !ok {
		return 0
	}
	speed, rtt := l.line()
	return min(int(speed*rtt.Seconds()*overlapRounds), overlapMost)
}

var overlapping atomic.Int64 // bytes that streams have reserved

// reserveOverlap returns how many of n bytes may wait in memory. Give them back later.
func reserveOverlap(n int) int {
	for {
		used := overlapping.Load()
		if n = min(n, overlapMost-int(used)); n < overlapLeast {
			return 0
		}
		if overlapping.CompareAndSwap(used, used+int64(n)) {
			return n
		}
	}
}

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
func newTail(to sender, reserved int, after func()) *tail {
	t := &tail{done: make(chan struct{})}
	t.more = sync.NewCond(&t.mu)
	go func() {
		defer close(t.done)
		defer overlapping.Add(-int64(reserved))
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
