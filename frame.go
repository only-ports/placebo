package placebo

import (
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"sync"
)

// Both directions of a stream are sequences of frames, see docs/protocol.md. Only the
// first frames are padded: that is where a TLS handshake inside the tunnel shows
// itself by the sizes of its messages.
const (
	frameHeader  = 4
	maxFrameData = 16<<10 - frameHeader // that a frame may hold
	sentData     = h2MaxPayload - frameHeader
	paddedFrames = 8

	frameKindShift = 14
	frameLength    = 1<<frameKindShift - 1
	kindData       = 0
	kindControl    = 1

	controlBroken = 1
	controlMoved  = 2
)

func paddingFor(n int) int {
	if n < 4<<10 {
		return 64 + rand.IntN(1024)
	}
	return rand.IntN(256)
}

// sender is where frames go: a stream of HTTP/2 or of HTTP/3.
type sender interface {
	// begin waits for the right to send at least so many bytes and returns how many may
	// be sent, up to want. Then frame is called for them, and end.
	begin(least, want int) (int, error)
	frame(b []byte) error // b without its first h2Head bytes, which it may use
	end(error) error
	CloseWrite() error
}

// source is where they come from.
type source interface {
	take([]piece) ([]piece, error) // waits for something
	consumed(int)                  // tells how much of it has been used
	leave()                        // nothing more will be taken
}

const (
	headroom  = h2Head + frameHeader // free space in front of data that is sent in place
	atOnce    = 4                    // frames in a batch
	leastSent = 1 << 10              // a window with less room than this is waited for
)

// sendBuffers are for reading from an application right into a batch.
var sendBuffers = sync.Pool{New: func() any { b := make([]byte, headroom+atOnce*sentData); return &b }}

type frameWriter struct {
	to   sender
	move chan sender // where to go on, may be nil
	busy sync.Mutex  // of who is sending
	sent int
	buf  []byte // of frames with padding

	count func(int) // of data that has gone, may be nil
	after func()    // called when the first stream has nothing more to carry, may be nil

	total   int     // bytes of data that have gone
	overlap overlap // what the old stream should still carry after a change
	tail    *tail   // which does that, may be nil
	left    int     // bytes to go there

	mu       sync.Mutex // for changing to and tail, and for
	finished bool
}

// follow goes over to another stream if there is one. A silent direction has to do it
// too: the old stream may end long before the new one.
func (f *frameWriter) follow() error {
	f.busy.Lock()
	defer f.busy.Unlock()
	return f.followLocked()
}

func (f *frameWriter) followLocked() error {
	select {
	case next := <-f.move:
		old := f.to
		var t *tail
		if f.total >= overlapFrom {
			f.left = f.overlap.begin()
		}
		if f.left > 0 {
			t = newTail(old, f.overlap, f.after)
		} else {
			if err := f.whole(kindControl, []byte{controlMoved}); err != nil {
				return err
			}
			if err := old.CloseWrite(); err != nil {
				return err
			}
			if f.after != nil {
				f.after()
			}
		}
		f.mu.Lock()
		f.to, f.tail = next, t
		finished := f.finished
		f.mu.Unlock()
		if finished { // while this was going on
			if t != nil {
				t.end()
			}
			return next.CloseWrite()
		}
	default:
	}
	return nil
}

// finish tells that there is nothing more to send. It may be called at any time.
func (f *frameWriter) finish() error {
	f.mu.Lock()
	f.finished = true
	to, t := f.to, f.tail
	f.mu.Unlock()
	if t != nil {
		t.end()
	}
	return to.CloseWrite()
}

// abandon ends what the old stream still carries.
func (f *frameWriter) abandon() {
	f.mu.Lock()
	f.finished = true
	t := f.tail
	f.mu.Unlock()
	if t != nil {
		t.end()
	}
}

// drain waits until the old stream has carried its part after a change.
func (f *frameWriter) drain() {
	f.busy.Lock()
	t := f.tail
	f.busy.Unlock()
	if t != nil {
		<-t.done
	}
}

// sendInPlace sends the data b[headroom:]. It spoils b: headers are written over what has
// already gone.
func (f *frameWriter) sendInPlace(b []byte) (int, error) {
	f.busy.Lock()
	defer f.busy.Unlock()
	if err := f.followLocked(); err != nil {
		return 0, err
	}
	if f.left > 0 {
		n := len(b) - headroom
		if err := f.tail.put(b); err != nil {
			return 0, err
		}
		if f.count != nil {
			f.count(n)
		}
		if f.left -= n; f.left <= 0 {
			f.tail.end()
		}
		return n, nil
	}
	f.total += len(b) - headroom
	pos := headroom
	for pos < len(b) {
		n, err := f.batch(b, pos)
		if f.count != nil {
			f.count(n)
		}
		if pos += n; err != nil {
			return pos - headroom, err
		}
	}
	return pos - headroom, nil
}

func (f *frameWriter) batch(b []byte, pos int) (int, error) {
	left := len(b) - pos
	if f.sent < paddedFrames {
		n := min(left, sentData-255)
		pad := min(paddingFor(n), sentData-n)
		got, err := f.to.begin(min(leastSent, frameHeader+n+pad), frameHeader+n+pad)
		if err != nil {
			return 0, err
		}
		n = min(n, got-frameHeader)
		pad = min(pad, got-frameHeader-n)
		return n, f.to.end(f.padded(kindData, b[pos:pos+n], pad))
	}
	left = min(left, atOnce*sentData)
	want := left + (left+sentData-1)/sentData*frameHeader
	got, err := f.to.begin(min(leastSent, want), want)
	if err != nil {
		return 0, err
	}
	start := pos
	for got > frameHeader && pos-start < left && err == nil {
		n := min(left-(pos-start), sentData, got-frameHeader)
		frame := b[pos-headroom : pos+n]
		putFrameHeader(frame[h2Head:], kindData, n, 0)
		err = f.to.frame(frame)
		pos += n
		got -= frameHeader + n
	}
	return pos - start, f.to.end(err)
}

func putFrameHeader(b []byte, kind, size, pad int) {
	binary.BigEndian.PutUint16(b, uint16(kind<<frameKindShift|size))
	binary.BigEndian.PutUint16(b[2:], uint16(pad))
}

var zeros [64 + 1024]byte

func (f *frameWriter) padded(kind int, content []byte, pad int) error {
	f.sent++
	f.buf = append(f.buf[:0], zeros[:headroom]...)
	putFrameHeader(f.buf[h2Head:], kind, len(content), pad)
	f.buf = append(append(f.buf, content...), zeros[:pad]...)
	err := f.to.frame(f.buf)
	if f.sent >= paddedFrames && kind == kindData {
		f.buf = nil
	}
	return err
}

// whole sends one frame that must not be cut.
func (f *frameWriter) whole(kind int, content []byte) error {
	pad := 0
	if f.sent < paddedFrames {
		pad = min(paddingFor(len(content)), sentData-len(content))
	}
	size := frameHeader + len(content) + pad
	if _, err := f.to.begin(size, size); err != nil {
		return err
	}
	return f.to.end(f.padded(kind, content, pad))
}

func (f *frameWriter) control(content ...byte) error {
	f.busy.Lock()
	defer f.busy.Unlock()
	return f.whole(kindControl, content)
}

// Write sends a part of a sequence of bytes.
func (f *frameWriter) Write(p []byte) (int, error) {
	b := sendBuffers.Get().(*[]byte)
	defer sendBuffers.Put(b)
	done := 0
	for done < len(p) {
		n := copy((*b)[headroom:], p[done:])
		sent, err := f.sendInPlace((*b)[:headroom+n])
		if done += sent; err != nil {
			return done, err
		}
	}
	return done, nil
}

// ReadFrom sends all that an application says until its end.
func (f *frameWriter) ReadFrom(r io.Reader) (total int64, err error) {
	c, _ := r.(net.Conn)
	for {
		var b *[]byte
		var n int
		var rerr error
		if c != nil {
			b, n, rerr = readPooled(c, &sendBuffers, headroom, nil)
		} else {
			b, n, rerr = readPlain(r, &sendBuffers, headroom)
		}
		if n > 0 {
			sent, err := f.sendInPlace((*b)[:headroom+n])
			sendBuffers.Put(b)
			if total += int64(sent); err != nil {
				return total, writeError{err}
			}
		}
		if rerr == io.EOF {
			return total, nil
		}
		if rerr != nil {
			return total, rerr
		}
	}
}

// writeError tells an error of the way out from one of the way in.
type writeError struct{ error }

func (e writeError) Unwrap() error { return e.error }

// broken tells the other side that the data is not complete, and why.
func (f *frameWriter) broken(why Reason) error { return f.control(controlBroken, codeOf(why)) }

var errFrame = errors.New("malformed frame")

// frameReader takes frames apart without copying data.
type frameReader struct {
	from source
	move chan source // where a stream that has moved goes on

	mayMove func() bool // nil means never

	q    []piece
	i    int // the piece that is being read
	off  int // in it
	size int // of all pieces

	fresh   bool // a data frame has begun and nothing of it was read
	data    int  // left in the current frame
	pad     int
	control int
	known   []byte // of a control frame, the start
	head    [frameHeader]byte
	have    int // of head
	err     error

	count func(int) // of data that has come, may be nil
	after func()    // called when the first stream is over, may be nil
}

// refill gives back what has been read and waits for more.
func (f *frameReader) refill() error {
	f.drop()
	var err error
	if f.q, err = f.from.take(f.q); err != nil {
		if errors.Is(err, io.EOF) && (f.data > 0 || f.pad > 0 || f.have > 0 || f.control > 0) {
			return io.ErrUnexpectedEOF
		}
		return err
	}
	f.size = 0
	for _, p := range f.q {
		f.size += len(p.b)
	}
	if f.count != nil {
		f.count(f.size)
	}
	return nil
}

func (f *frameReader) drop() {
	for _, p := range f.q {
		p.release()
	}
	clear(f.q)
	f.q, f.i, f.off = f.q[:0], 0, 0
	if f.size > 0 {
		f.from.consumed(f.size)
		f.size = 0
	}
}

// rest is what can be read without waiting, up to the end of a piece.
func (f *frameReader) rest() []byte {
	for f.i < len(f.q) {
		if b := f.q[f.i].b[f.off:]; len(b) > 0 {
			return b
		}
		f.i, f.off = f.i+1, 0
	}
	return nil
}

// next goes to the next data frame. Without wait it returns false if that has not come yet.
func (f *frameReader) next(wait bool) (bool, error) {
	for !f.fresh {
		b := f.rest()
		if b == nil {
			if !wait {
				return false, nil
			}
			if err := f.refill(); err != nil {
				return false, f.fail(err)
			}
			continue
		}
		switch {
		case f.control > 0:
			if !wait {
				return false, nil // it may take away what has been gathered
			}
			n := min(f.control, len(b))
			f.known = append(f.known, b[:min(n, 2-min(2, len(f.known)))]...)
			f.off += n
			if f.control -= n; f.control == 0 {
				if err := f.obey(); err != nil {
					return false, f.fail(err)
				}
			}
		case f.pad > 0:
			n := min(f.pad, len(b))
			f.off += n
			f.pad -= n
		default:
			n := copy(f.head[f.have:], b)
			f.off += n
			if f.have += n; f.have < frameHeader {
				continue
			}
			f.have = 0
			first, pad := int(binary.BigEndian.Uint16(f.head[:])), int(binary.BigEndian.Uint16(f.head[2:]))
			kind, size := first>>frameKindShift, first&frameLength
			if kind > kindControl || size > maxFrameData || pad > frameLength || kind == kindControl && size == 0 {
				return false, f.fail(because(ReasonBroken, errFrame))
			}
			f.pad = pad
			if kind == kindControl {
				f.control, f.known = size, f.known[:0]
			} else {
				f.data, f.fresh = size, true
			}
		}
	}
	return true, nil
}

// obey does what a control frame says.
func (f *frameReader) obey() error {
	switch f.known[0] {
	case controlBroken:
		if len(f.known) < 2 {
			return because(ReasonBroken, errFrame)
		}
		return because(ReasonBroken, &Error{Reason: reasonOf(f.known[1])})
	case controlMoved:
		if f.mayMove == nil || !f.mayMove() {
			return because(ReasonBroken, errFrame)
		}
		f.drop() // nothing but padding follows
		f.pad = 0
		f.from.leave()
		from, ok := <-f.move
		if !ok {
			return io.ErrUnexpectedEOF
		}
		f.from = from
		if f.after != nil {
			f.after()
		}
	}
	return nil
}

// fail remembers an error: nothing can be read after it.
func (f *frameReader) fail(err error) error {
	if err != nil && f.err == nil {
		f.err = err
		f.drop()
	}
	return err
}

// Read returns data of a sequence of bytes.
func (f *frameReader) Read(p []byte) (int, error) {
	if f.err != nil {
		return 0, f.err
	}
	if len(p) == 0 {
		return 0, nil
	}
	for f.data == 0 {
		f.fresh = false
		if _, err := f.next(true); err != nil {
			return 0, err
		}
	}
	done := 0
	for done < len(p) && f.data > 0 {
		b := f.rest()
		if b == nil {
			if done > 0 {
				break
			}
			if err := f.refill(); err != nil {
				return 0, f.fail(err)
			}
			continue
		}
		n := copy(p[done:], b[:min(len(b), f.data)])
		f.off += n
		f.data -= n
		done += n
	}
	return done, nil
}

// WriteTo gives everything to an application until the end.
func (f *frameReader) WriteTo(w io.Writer) (total int64, err error) {
	if f.err != nil {
		return 0, ended(f.err)
	}
	var all [][]byte
	for {
		all = all[:0]
		size := 0
		for {
			for f.data == 0 {
				f.fresh = false
				if ok, err := f.next(size == 0); err != nil {
					return total, ended(err)
				} else if !ok {
					break
				}
			}
			b := f.rest()
			if b == nil || f.data == 0 {
				if size > 0 {
					break
				}
				if err := f.refill(); err != nil {
					return total, ended(f.fail(err))
				}
				continue
			}
			b = b[:min(len(b), f.data)]
			f.off += len(b)
			f.data -= len(b)
			size += len(b)
			all = append(all, b)
		}
		out := net.Buffers(all)
		n, err := out.WriteTo(w)
		if total += n; err != nil {
			f.drop()
			return total, writeError{err}
		}
		if f.rest() == nil {
			f.drop() // do not hold memory while waiting
		}
	}
}

// ended turns the usual end of a sequence into no error.
func ended(err error) error {
	if err == io.EOF {
		return nil
	}
	return err
}

// readDatagram returns the next datagram. What does not fit into p is lost.
func (f *frameReader) readDatagram(p []byte) (int, error) {
	if f.err != nil {
		return 0, f.err
	}
	f.fresh = false
	if _, err := f.next(true); err != nil {
		return 0, err
	}
	done := 0
	for f.data > 0 {
		b := f.rest()
		if b == nil {
			if err := f.refill(); err != nil {
				return 0, f.fail(err)
			}
			continue
		}
		n := min(len(b), f.data)
		done += copy(p[done:], b[:n])
		f.off += n
		f.data -= n
	}
	return done, nil
}

// noEOF turns the end of a body into an error where it must not end.
func noEOF(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}
