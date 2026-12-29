package placebo

import (
	"sync"
	"sync/atomic"
)

const (
	chunkSize = 64 << 10
	// Less than this is copied: a few bytes must not keep a whole chunk.
	copyBelow = 4 << 10
)

// chunk is a piece of memory that data is decrypted into. Streams keep parts of it.
type chunk struct {
	b    [chunkSize]byte
	refs atomic.Int32
}

var chunks = sync.Pool{New: func() any { return new(chunk) }}

func newChunk() *chunk {
	c := chunks.Get().(*chunk)
	c.refs.Store(1)
	return c
}

func (c *chunk) release() {
	if c.refs.Add(-1) == 0 {
		chunks.Put(c)
	}
}

// alone tells that no stream keeps a part.
func (c *chunk) alone() bool { return c.refs.Load() == 1 }

// piece is data of a stream on its way to the application.
type piece struct {
	b []byte
	c *chunk // may be nil
}

func (c *chunk) piece(b []byte) piece {
	if len(b) < copyBelow {
		return piece{append([]byte(nil), b...), nil}
	}
	c.refs.Add(1)
	return piece{b, c}
}

func (p piece) release() {
	if p.c != nil {
		p.c.release()
	}
}

// gate is a lock that lets urgent ones in before the others. Those with the same
// urgency go in turn.
type gate struct {
	mu            sync.Mutex
	busy          bool
	urgent, later []chan struct{}
}

func (g *gate) lock(urgent bool) {
	g.mu.Lock()
	if !g.busy {
		g.busy = true
		g.mu.Unlock()
		return
	}
	turn := make(chan struct{})
	if urgent {
		g.urgent = append(g.urgent, turn)
	} else {
		g.later = append(g.later, turn)
	}
	g.mu.Unlock()
	<-turn
}

func (g *gate) unlock() {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, q := range []*[]chan struct{}{&g.urgent, &g.later} {
		if len(*q) > 0 {
			close((*q)[0])
			(*q)[0] = nil
			*q = (*q)[1:]
			return
		}
	}
	g.busy = false
}
