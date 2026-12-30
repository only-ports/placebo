package placebo

import (
	"bytes"
	"crypto/rand"
	"io"
	mrand "math/rand/v2"
	"testing"
	"time"
)

// slowWriter lets the old stream fall behind the new one.
type slowWriter struct{ io.WriteCloser }

func (w slowWriter) Write(p []byte) (int, error) {
	time.Sleep(200 * time.Microsecond)
	return w.WriteCloser.Write(p)
}

// Whatever part of a transfer goes through the old stream, the reader gets it in order.
func TestOverlap(t *testing.T) {
	for _, c := range []struct{ before, overlap, size int }{
		{2 << 20, 1 << 20, 5 << 20},
		{2 << 20, 1 << 20, 2<<20 + 300<<10}, // it ends before the old stream has got its part
		{2 << 20, 1 << 20, 2 << 20},         // or right after the change
		{2 << 20, 0, 4 << 20},
		{100 << 10, 1 << 20, 4 << 20}, // too little so far to keep anything up
	} {
		data := make([]byte, c.size)
		_, _ = rand.Read(data)
		r1, w1 := io.Pipe()
		r2, w2 := io.Pipe()
		first, second := &ioPipe{r1, slowWriter{w1}, func() {}}, &ioPipe{r2, w2, func() {}}
		w := &frameWriter{to: first, move: make(chan sender, 1), overlap: overlap{c.overlap, r1}}
		r := &frameReader{from: first, move: make(chan source, 1), mayMove: func() bool { return true }}
		r.move <- second
		go func() {
			for sent := 0; sent < len(data); {
				n := min(1+mrand.IntN(150<<10), len(data)-sent)
				if sent < c.before {
					n = min(n, c.before-sent)
				} else if w.move != nil && w.to == sender(first) && len(w.move) == 0 {
					w.move <- second
				}
				if k, err := w.Write(data[sent : sent+n]); k != n || err != nil {
					t.Error(k, err)
				}
				sent += n
			}
			if w.to == sender(first) {
				w.move <- second
				_ = w.follow()
			}
			_ = w.finish()
			w.drain()
		}()
		got, err := io.ReadAll(r)
		if err != nil || !bytes.Equal(got, data) {
			t.Errorf("%+v: %d bytes of %d, %v", c, len(got), len(data), err)
		}
	}
}

// A flow that is closed in the middle of a change leaves nothing behind.
func TestOverlapEnds(t *testing.T) {
	r1, w1 := io.Pipe()
	r2, w2 := io.Pipe()
	defer r2.Close()
	line := new(int)
	first := &ioPipe{r1, w1, func() { r1.Close() }}
	f := newFlow(cancelled{first})
	f.out.total, f.out.overlap = overlapFrom, overlap{1 << 20, line}
	f.out.move <- &ioPipe{r2, w2, func() {}}
	go func() { _, _ = io.Copy(io.Discard, r1) }()
	if _, err := f.out.Write(make([]byte, 1000)); err != nil { // much less than what the old one waits for
		t.Fatal(err)
	}
	if _, busy := overlapping.Load(line); !busy {
		t.Fatal("no overlap")
	}
	f.Close()
	for start := time.Now(); ; time.Sleep(time.Millisecond) {
		if _, busy := overlapping.Load(line); !busy {
			return
		}
		if time.Since(start) > 3*time.Second {
			t.Fatal("it goes on")
		}
	}
}

type cancelled struct{ *ioPipe }

func (p cancelled) cancel() { p.stop() }

// Tiny pieces must not take a whole buffer each.
func TestOverlapJoinsPieces(t *testing.T) {
	r, w := io.Pipe()
	defer r.Close()
	q := newTail(&ioPipe{r, w, func() {}}, overlap{}, nil)
	for range 1000 {
		if err := q.put(make([]byte, headroom+10)); err != nil {
			t.Fatal(err)
		}
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.queue) > 2 {
		t.Errorf("%d buffers for 10 KB", len(q.queue))
	}
}
