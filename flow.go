package placebo

import (
	"io"
	"sync"
	"sync/atomic"
)

// pipe is one stream of a connection, of HTTP/2 or HTTP/3.
type pipe interface {
	sender
	source
	cancel() // ends it at once, does nothing if it is over
}

// flow is what goes on between an application and its target. It begins in one pipe and
// may go on in a pipe of another connection.
type flow struct {
	in  frameReader
	out frameWriter

	mu       sync.Mutex
	pipes    []pipe
	promised bool // the other side may move
	over     bool
	done     chan struct{} // closed at the end

	moved atomic.Int32 // directions
	left  func()       // called when both have moved, may be nil
}

func newFlow(p pipe) *flow {
	f := &flow{pipes: []pipe{p}, done: make(chan struct{})}
	f.in.from, f.in.move, f.in.mayMove = p, make(chan source, 1), f.mayMove
	f.out.to, f.out.move = p, make(chan sender, 1)
	f.in.after, f.out.after = f.half, f.half
	return f
}

func (f *flow) half() {
	if f.moved.Add(1) == 2 && f.left != nil {
		go f.left()
	}
}

// promise lets the other side move, which works once. goOn has to follow, or refuse.
func (f *flow) promise() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.over || f.promised {
		return false
	}
	f.promised = true
	return true
}

func (f *flow) refuse() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.promised = false
}

// first is the pipe that the flow began in.
func (f *flow) first() pipe {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.pipes[0]
}

func (f *flow) mayMove() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.promised
}

// goOn lets both directions move to another pipe, each when it is ready. That works once.
func (f *flow) goOn(p pipe) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.over || len(f.pipes) > 1 {
		return false
	}
	f.out.overlap = overlapFor(f.pipes[0]) // the writer looks at it after it has got the pipe
	f.pipes = append(f.pipes, p)
	f.in.move <- p
	f.out.move <- p
	go func() { _ = f.out.follow() }() // an error shows itself when somebody reads
	return true
}

// lost tells the reader that the pipe the other side goes on in will not come.
func (f *flow) lost() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.over && len(f.pipes) == 1 {
		f.over = true
		close(f.in.move)
	}
}

// CloseWrite tells the other side that there is nothing more to send. Everything has gone
// when it returns.
func (f *flow) CloseWrite() error {
	err := f.out.finish()
	f.out.drain()
	return err
}

// Close ends the flow in both directions at once.
func (f *flow) Close() error {
	f.mu.Lock()
	pipes := f.pipes
	if !f.over {
		f.over = true
		if len(pipes) == 1 {
			close(f.in.move)
		}
	}
	if !over(f.done) {
		close(f.done)
	}
	f.mu.Unlock()
	for _, p := range pipes {
		p.cancel()
	}
	f.out.abandon()
	return nil
}

// ioPipe makes a pipe of a stream that has its own flow control.
type ioPipe struct {
	r    io.Reader
	w    io.WriteCloser
	stop func()
}

func (p ioPipe) begin(_, want int) (int, error) { return want, nil }
func (p ioPipe) end(err error) error            { return err }
func (p ioPipe) CloseWrite() error              { return p.w.Close() }
func (p ioPipe) consumed(int)                   {}
func (p ioPipe) leave()                         {}
func (p ioPipe) cancel()                        { p.stop() }

func (p ioPipe) frame(b []byte) error {
	_, err := p.w.Write(b[h2Head:])
	return err
}

func (p ioPipe) take(q []piece) ([]piece, error) {
	c := newChunk()
	defer c.release()
	n, err := p.r.Read(c.b[:])
	if n > 0 {
		return append(q[:0], c.piece(c.b[:n])), nil
	}
	if err == nil {
		err = io.ErrNoProgress
	}
	return nil, err
}
