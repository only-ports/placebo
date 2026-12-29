package placebo

import (
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
)

// Both bodies of a stream are sequences of frames, see docs/protocol.md. Only the
// first frames are padded: that is where a TLS handshake inside the tunnel shows
// itself by the sizes of its messages.
const (
	frameHeader  = 4
	maxFrameData = 16<<10 - frameHeader
	paddedFrames = 8

	frameKindShift = 14
	frameLength    = 1<<frameKindShift - 1
	kindData       = 0
	kindControl    = 1

	controlBroken = 1
)

func paddingFor(n int) int {
	if n < 4<<10 {
		return 64 + rand.IntN(1024)
	}
	return rand.IntN(256)
}

var zeros [64 + 1024]byte

type frameWriter struct {
	w     io.Writer
	flush func() error // may be nil
	sent  int
	buf   []byte
}

func (f *frameWriter) frame(kind int, content []byte) error {
	pad := 0
	if f.sent < paddedFrames {
		pad = paddingFor(len(content))
		f.sent++
	}
	f.buf = binary.BigEndian.AppendUint16(f.buf[:0], uint16(kind<<frameKindShift|len(content)))
	f.buf = binary.BigEndian.AppendUint16(f.buf, uint16(pad))
	f.buf = append(f.buf, content...)
	f.buf = append(f.buf, zeros[:pad]...)
	_, err := f.w.Write(f.buf)
	return err
}

func (f *frameWriter) end() error {
	if f.flush == nil {
		return nil
	}
	return f.flush()
}

// Write sends a part of a sequence of bytes.
func (f *frameWriter) Write(p []byte) (int, error) {
	done := 0
	for done < len(p) {
		n := min(len(p)-done, maxFrameData)
		if err := f.frame(kindData, p[done:done+n]); err != nil {
			return done, err
		}
		done += n
	}
	return done, f.end()
}

// broken tells the other side that the data is not complete, and why.
func (f *frameWriter) broken(why Reason) error {
	if err := f.frame(kindControl, []byte{controlBroken, codeOf(why)}); err != nil {
		return err
	}
	return f.end()
}

var errFrame = errors.New("malformed frame")

type frameReader struct {
	r    io.Reader
	data int // left in the current frame
	pad  int
	err  error
}

// next goes to the next data frame.
func (f *frameReader) next() error {
	for {
		if f.pad > 0 {
			if _, err := io.CopyN(io.Discard, f.r, int64(f.pad)); err != nil {
				return noEOF(err)
			}
			f.pad = 0
		}
		var h [frameHeader]byte
		if _, err := io.ReadFull(f.r, h[:]); err != nil {
			return err // a clean EOF is possible only between frames
		}
		first, second := int(binary.BigEndian.Uint16(h[:])), int(binary.BigEndian.Uint16(h[2:]))
		kind, size := first>>frameKindShift, first&frameLength
		if kind > kindControl || size > maxFrameData || second > frameLength || kind == kindControl && size == 0 {
			return because(ReasonBroken, errFrame)
		}
		f.pad = second
		if kind == kindData {
			f.data = size
			return nil
		}
		if err := f.control(size); err != nil {
			return err
		}
	}
}

func (f *frameReader) control(size int) error {
	var b [2]byte
	known := b[:min(size, len(b))]
	if _, err := io.ReadFull(f.r, known); err != nil {
		return noEOF(err)
	}
	if b[0] == controlBroken {
		if size < 2 {
			return because(ReasonBroken, errFrame)
		}
		return because(ReasonBroken, &Error{Reason: reasonOf(b[1])})
	}
	_, err := io.CopyN(io.Discard, f.r, int64(size-len(known)))
	return noEOF(err)
}

// fail remembers an error: nothing can be read after it.
func (f *frameReader) fail(err error) error {
	if err != nil && f.err == nil {
		f.err = err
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
		if err := f.next(); err != nil {
			return 0, f.fail(err)
		}
	}
	n, err := f.r.Read(p[:min(len(p), f.data)])
	f.data -= n
	if f.data > 0 || f.pad > 0 {
		err = noEOF(err)
	}
	return n, f.fail(err)
}

// readDatagram returns the next datagram. What does not fit into p is lost.
func (f *frameReader) readDatagram(p []byte) (int, error) {
	if f.err != nil {
		return 0, f.err
	}
	if err := f.next(); err != nil {
		return 0, f.fail(err)
	}
	n, err := io.ReadFull(f.r, p[:min(len(p), f.data)])
	if err == nil && n < f.data {
		_, err = io.CopyN(io.Discard, f.r, int64(f.data-n))
	}
	f.data = 0
	return n, f.fail(noEOF(err))
}

// noEOF turns the end of a body into an error where it must not end.
func noEOF(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}
