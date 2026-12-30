package placebo

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2/hpack"
)

// This is HTTP/2 (RFC 9113) for connections between a client and a server that know each
// other. A general implementation spends more on passing every frame between goroutines
// than on encryption, and tells the other side about every few kilobytes it has read,
// which no browser does. Strangers never meet this code: the usual server answers them.

const (
	h2Head       = 9
	h2MaxFrame   = 16 << 10 // the default, nobody here asks for more
	h2MaxPayload = h2MaxFrame - h2Head
	h2Window     = 65535 // before the settings
	h2MaxWindow  = 1<<31 - 1
	h2MaxHeaders = 64 << 10

	h2Data         = 0
	h2Headers      = 1
	h2Priority     = 2
	h2Reset        = 3
	h2Settings     = 4
	h2Push         = 5
	h2Ping         = 6
	h2GoAway       = 7
	h2WindowUpdate = 8
	h2Continuation = 9

	h2End        = 1 // flags; the first one is an acknowledgement in settings and pings
	h2EndHeaders = 4
	h2Padded     = 8
	h2WithWeight = 32

	h2SetTable   = 1
	h2SetPush    = 2
	h2SetStreams = 3
	h2SetWindow  = 4
	h2SetList    = 6

	h2NoError = 0
	h2Refused = 7
	h2Cancel  = 8

	// updateAfter is when a browser reports what it has read even if it is little.
	updateAfter = 5 * time.Second
)

const h2Preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

// h2Windows are what this side lets the other one send.
type h2Windows struct {
	stream, conn int64
	report       int64 // of the stream: how much has to be read to say so
	reportConn   int64
}

type h2Conn struct {
	c       net.Conn // TLS
	batch   *batchConn
	client  bool
	windows h2Windows
	replies atomic.Int32                         // on their way
	held    int64                                // bytes that have come and nobody has taken yet; guarded by mu
	accept  func(*h2Stream, []hpack.HeaderField) // of a server
	most    int                                  // streams that the client may have open, 0 means any number
	pace    *governor                            // may be nil

	gate gate // for writing and for the encoder
	enc  *hpack.Encoder
	encb bytes.Buffer
	dec  *hpack.Decoder

	mu      sync.Mutex
	streams map[uint32]*h2Stream
	next    uint32
	limit   uint32 // of streams, set by the other side
	send    int64
	start   int64 // window of a new stream
	unsaid  int64 // read and not reported
	said    time.Time
	pings   map[[8]byte]chan struct{}
	going   bool // the other side takes no new streams
	err     error
	done    chan struct{}
	freeAt  time.Time
}

func newH2Conn(c net.Conn, batch *batchConn, client bool, w h2Windows) *h2Conn {
	h := &h2Conn{c: c, batch: batch, client: client, windows: w, streams: map[uint32]*h2Stream{}, next: 1, limit: 100,
		send: h2Window, start: h2Window, said: time.Now(), pings: map[[8]byte]chan struct{}{}, done: make(chan struct{}), freeAt: time.Now()}
	h.enc = hpack.NewEncoder(&h.encb)
	h.dec = hpack.NewDecoder(4096, nil)
	h.dec.SetMaxStringLength(h2MaxHeaders)
	if batch != nil {
		h.pace = newGovernor(batch.Conn)
	}
	return h
}

// h2Stream is one request and its answer.
type h2Stream struct {
	h  *h2Conn
	id uint32

	// Guarded by h.mu.
	send    int64
	room    *sync.Cond // there is something to send into, or the end
	ready   *sync.Cond // there is something to read, or the end
	pieces  []piece
	unsaid  int64
	said    time.Time
	headers []hpack.HeaderField // of the answer, on the side of the client
	answer  bool
	ended   bool // the other side has nothing more to say
	closed  bool // this side
	left    bool // nobody will take what comes
	onLost  func()
	err     error

	granted int // of begin, not used yet

	bulk     bool // lets others go first
	run      int  // bytes sent without a pause
	lastSent time.Time
}

func (h *h2Conn) stream(id uint32) *h2Stream { // h.mu is held
	s := &h2Stream{h: h, id: id, send: h.start, said: time.Now()}
	s.room, s.ready = sync.NewCond(&h.mu), sync.NewCond(&h.mu)
	h.streams[id] = s
	return s
}

func putH2Head(b []byte, size int, kind, flags byte, id uint32) {
	b[0], b[1], b[2], b[3], b[4] = byte(size>>16), byte(size>>8), byte(size), kind, flags
	binary.BigEndian.PutUint32(b[5:], id)
}

func appendH2Frame(b []byte, kind, flags byte, id uint32, payload []byte) []byte {
	var head [h2Head]byte
	putH2Head(head[:], len(payload), kind, flags, id)
	return append(append(b, head[:]...), payload...)
}

// hello is what Chrome sends first: in one record, before its request.
func (h *h2Conn) hello() []byte {
	b := []byte(h2Preface)
	var s []byte
	for _, v := range []struct {
		id    uint16
		value uint32
	}{{h2SetTable, 65536}, {h2SetPush, 0}, {h2SetWindow, uint32(h.windows.stream)}, {h2SetList, 262144}} {
		s = binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint16(s, v.id), v.value)
	}
	h.dec.SetAllowedMaxDynamicTableSize(65536)
	b = appendH2Frame(b, h2Settings, 0, 0, s)
	return appendH2Frame(b, h2WindowUpdate, 0, 0, binary.BigEndian.AppendUint32(nil, uint32(h.windows.conn-h2Window)))
}

// usualWindow is what the usual server lets a whole connection send at first.
const usualWindow = 1 << 20

// widen tells the client that it may send more than the usual server has allowed.
func (h *h2Conn) widen(from int64) []byte {
	b := appendH2Frame(nil, h2Settings, 0, 0, binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint16(nil, h2SetWindow), uint32(h.windows.stream)))
	return appendH2Frame(b, h2WindowUpdate, 0, 0, binary.BigEndian.AppendUint32(nil, uint32(h.windows.conn-from)))
}

// write sends whole frames.
func (h *h2Conn) write(b []byte) error {
	h.gate.lock(true)
	defer h.gate.unlock()
	_, err := h.c.Write(b)
	return h.broken(err)
}

func (h *h2Conn) control(kind, flags byte, id uint32, payload []byte) error {
	return h.write(appendH2Frame(nil, kind, flags, id, payload))
}

// reply answers in the background: reading must not wait for writing. Who asks for more and
// more without reading the answers has to go.
func (h *h2Conn) reply(send func() error) error {
	if h.replies.Add(1) > mostReplies {
		return h2Error("too many questions at once")
	}
	go func() {
		_ = send()
		h.replies.Add(-1)
	}()
	return nil
}

const mostReplies = 1000

func (h *h2Conn) broken(err error) error {
	if err != nil {
		h.fail(err)
	}
	return err
}

// fail ends the connection and all its streams.
func (h *h2Conn) fail(err error) {
	h.mu.Lock()
	if h.err != nil {
		h.mu.Unlock()
		return
	}
	h.err = err
	for _, s := range h.streams {
		s.fail(err)
	}
	h.mu.Unlock()
	close(h.done)
	h.c.Close()
}

func (h *h2Conn) Close() error {
	h.fail(net.ErrClosed)
	return nil
}

// fail wakes everybody who waits for the stream; h.mu is held.
func (s *h2Stream) fail(err error) {
	if s.err == nil {
		s.err = err
	}
	s.room.Broadcast()
	s.ready.Broadcast()
	if s.onLost != nil {
		s.onLost()
	}
}

// onEnd calls a function that does not block when the stream breaks or is cancelled.
func (s *h2Stream) onEnd(do func()) {
	s.h.mu.Lock()
	defer s.h.mu.Unlock()
	if s.onLost = do; s.err != nil {
		do()
	}
}

// canOpen tells whether one more stream fits.
func (h *h2Conn) canOpen() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.err == nil && !h.going && uint32(len(h.streams)) < h.limit && h.next < 1<<31-1
}

func (h *h2Conn) over() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.err != nil || h.going && len(h.streams) == 0
}

func (h *h2Conn) why() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.err
}

var errClosing = errors.New("the server is closing the connection")

// open sends a request with a body that is written later.
func (h *h2Conn) open(fields []hpack.HeaderField) (*h2Stream, error) {
	h.gate.lock(true) // numbers of streams have to go out in order
	defer h.gate.unlock()
	h.mu.Lock()
	if h.err != nil || h.going {
		err := h.err
		h.mu.Unlock()
		if err == nil {
			err = errClosing
		}
		return nil, err
	}
	s := h.stream(h.next)
	h.next += 2
	h.mu.Unlock()
	return s, h.sendHeaders(s.id, 0, fields)
}

// respond answers a request.
func (s *h2Stream) respond(fields []hpack.HeaderField, end bool) error {
	s.h.gate.lock(true)
	defer s.h.gate.unlock()
	var flags byte
	if end {
		flags = h2End
	}
	return s.h.sendHeaders(s.id, flags, fields)
}

// sendHeaders is called with the gate locked.
func (h *h2Conn) sendHeaders(id uint32, flags byte, fields []hpack.HeaderField) error {
	h.encb.Reset()
	h.encb.Write(make([]byte, h2Head))
	if h.client { // Chrome gives every request a weight
		flags |= h2WithWeight
		h.encb.Write([]byte{0x80, 0, 0, 0, 255})
	}
	for _, f := range fields {
		if err := h.enc.WriteField(f); err != nil {
			return h.broken(err)
		}
	}
	b := h.encb.Bytes()
	if len(b) > h2MaxFrame {
		return h.broken(errors.New("the headers are too long"))
	}
	putH2Head(b, len(b)-h2Head, h2Headers, flags|h2EndHeaders, id)
	_, err := h.c.Write(b)
	return h.broken(err)
}

// ping waits for the answer to a ping.
func (h *h2Conn) ping(ctx context.Context) error {
	var id [8]byte
	_, _ = rand.Read(id[:])
	pong := make(chan struct{})
	h.mu.Lock()
	h.pings[id] = pong
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		delete(h.pings, id)
		h.mu.Unlock()
	}()
	go func() { _ = h.control(h2Ping, 0, 0, id[:]) }() // a frozen connection may not take it at all
	select {
	case <-pong:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-h.done:
		return h.err
	}
}

const (
	bulkFrom  = 256 << 10 // bytes without a pause
	bulkPause = 2 * time.Second
)

// weigh finds out if the stream is a big transfer.
func (s *h2Stream) weigh(n int) {
	now := time.Now()
	if now.Sub(s.lastSent) > bulkPause {
		s.run = 0
	}
	s.lastSent = now
	s.run += n
	if bulk := s.run > bulkFrom; bulk != s.bulk {
		s.bulk = bulk
		if bulk && s.h.pace != nil {
			s.h.pace.begins()
		}
	}
}

// begin reserves the right to send frames with least to want bytes in them and waits
// for it. The caller sends them with frame and then calls end.
func (s *h2Stream) begin(least, want int) (int, error) {
	h := s.h
	s.weigh(want)
	paced := s.bulk && h.pace != nil
	if paced {
		n := h.pace.atOnce()
		want = max(least, min(want, n+n/sentData*frameHeader))
	} else if h.pace != nil {
		h.pace.others()
	}
	h.mu.Lock()
	for {
		if s.err != nil || s.closed {
			err := s.err
			h.mu.Unlock()
			if err == nil {
				err = net.ErrClosed
			}
			return 0, err
		}
		if n := min(s.send, h.send, int64(want)); n >= int64(min(least, want)) {
			s.send -= n
			h.send -= n
			h.mu.Unlock()
			s.granted = int(n)
			if paced {
				h.pace.pass()
			}
			h.gate.lock(!s.bulk)
			h.batch.cork()
			return int(n), nil
		}
		s.room.Wait()
	}
}

// frame sends b without its first h2Head bytes, which it uses.
func (s *h2Stream) frame(b []byte) error {
	s.granted -= len(b) - h2Head
	putH2Head(b, len(b)-h2Head, h2Data, 0, s.id)
	_, err := s.h.c.Write(b)
	return err
}

func (s *h2Stream) end(err error) error {
	h := s.h
	if e := h.batch.uncork(); err == nil {
		err = e
	}
	h.gate.unlock()
	if s.granted > 0 {
		h.mu.Lock()
		s.send += int64(s.granted)
		h.send += int64(s.granted)
		h.wake()
		h.mu.Unlock()
	}
	return h.broken(err)
}

// wake tells everybody that there may be room now; h.mu is held.
func (h *h2Conn) wake() {
	for _, s := range h.streams {
		s.room.Broadcast()
	}
}

// CloseWrite tells the other side that there is nothing more to come.
func (s *h2Stream) CloseWrite() error {
	h := s.h
	h.mu.Lock()
	if s.closed || s.err != nil {
		err := s.err
		h.mu.Unlock()
		return err
	}
	s.closed = true
	s.room.Broadcast()
	h.forget(s)
	h.mu.Unlock()
	return h.control(h2Data, h2End, s.id, nil)
}

// forget removes a stream that is over in both directions; h.mu is held.
func (h *h2Conn) forget(s *h2Stream) {
	if s.closed && s.ended && h.streams[s.id] == s {
		delete(h.streams, s.id)
		h.freeAt = time.Now()
	}
}

// cancel ends the stream at once. What has not been read is lost.
func (s *h2Stream) cancel() {
	h := s.h
	h.mu.Lock()
	open := h.streams[s.id] == s
	silent := s.closed || s.ended && !h.client // the usual server says that all is well then
	delete(h.streams, s.id)
	if open {
		h.freeAt = time.Now()
	}
	s.fail(net.ErrClosed)
	left := 0
	for _, p := range s.pieces {
		left += len(p.b)
		p.release()
	}
	s.pieces = nil
	if left > 0 {
		s.ended = false // the data is not complete any more
	}
	broken := h.err != nil
	h.mu.Unlock()
	h.read(nil, left)
	if open && !broken {
		code := uint32(h2Cancel)
		if silent {
			code = h2NoError
		}
		_ = h.control(h2Reset, 0, s.id, binary.BigEndian.AppendUint32(nil, code))
	}
}

// leave lets what still comes go by.
func (s *h2Stream) leave() {
	s.h.mu.Lock()
	n := 0
	for _, p := range s.pieces {
		n += len(p.b)
		p.release()
	}
	s.pieces, s.left = nil, true
	s.h.mu.Unlock()
	s.h.read(nil, n)
}

// take waits for data and returns all there is.
func (s *h2Stream) take(q []piece) ([]piece, error) {
	h := s.h
	h.mu.Lock()
	defer h.mu.Unlock()
	for len(s.pieces) == 0 {
		switch {
		case s.ended:
			return nil, io.EOF
		case s.err != nil:
			return nil, s.err
		}
		s.ready.Wait()
	}
	q = append(q[:0], s.pieces...)
	clear(s.pieces)
	s.pieces = s.pieces[:0]
	return q, nil
}

// consumed gives the room of what was taken back to the other side.
func (s *h2Stream) consumed(n int) { s.h.read(s, n) }

// read reports what was read like a browser does: once half of the window is used or
// after a while.
func (h *h2Conn) read(s *h2Stream, n int) {
	if n == 0 {
		return
	}
	var conn, stream int64
	now := time.Now()
	h.mu.Lock()
	h.unsaid += int64(n)
	h.held -= int64(n)
	if h.unsaid >= h.windows.reportConn || now.Sub(h.said) > updateAfter {
		conn, h.unsaid, h.said = h.unsaid, 0, now
	}
	if s != nil && !s.ended && s.err == nil {
		s.unsaid += int64(n)
		if s.unsaid >= h.windows.report || now.Sub(s.said) > updateAfter {
			stream, s.unsaid, s.said = s.unsaid, 0, now
		}
	}
	broken := h.err != nil
	h.mu.Unlock()
	if broken || conn == 0 && stream == 0 {
		return
	}
	// In a TLS record each, like a browser does.
	if stream > 0 {
		_ = h.control(h2WindowUpdate, 0, s.id, binary.BigEndian.AppendUint32(nil, uint32(stream)))
	}
	if conn > 0 {
		_ = h.control(h2WindowUpdate, 0, 0, binary.BigEndian.AppendUint32(nil, uint32(conn)))
	}
}

// wait returns the headers of the answer.
func (s *h2Stream) wait(ctx context.Context) ([]hpack.HeaderField, error) {
	defer context.AfterFunc(ctx, func() {
		s.h.mu.Lock()
		s.ready.Broadcast()
		s.h.mu.Unlock()
	})()
	s.h.mu.Lock()
	defer s.h.mu.Unlock()
	for !s.answer {
		switch {
		case ctx.Err() != nil:
			return nil, ctx.Err()
		case s.err != nil:
			return nil, s.err
		case s.ended:
			return nil, io.ErrUnexpectedEOF
		}
		s.ready.Wait()
	}
	return s.headers, nil
}

type h2Error string

func (e h2Error) Error() string { return "HTTP/2: " + string(e) }

// run reads frames until the end of the connection. before is what has been read ahead.
func (h *h2Conn) run(before []byte) {
	r := &h2Reader{h: h, c: newChunk()}
	r.w = copy(r.c.b[:], before)
	err := r.parse()
	for err == nil {
		r.space()
		var n int
		n, err = h.c.Read(r.c.b[r.w:])
		if r.w += n; n > 0 {
			if e := r.parse(); e != nil {
				err = e
			}
		}
	}
	r.c.release()
	h.fail(noEOF(err)) // nothing that was going on is complete
}

// h2Reader cuts what comes into frames. Data stays where it was decrypted to until the
// application has it.
type h2Reader struct {
	h    *h2Conn
	c    *chunk
	r, w int

	left   int // of the data frame that is being read
	pad    int
	stream *h2Stream
	ends   bool
	first  bool // settings have come

	block   []byte // headers that go on in the next frame
	blockID uint32
	blockF  byte
}

// space makes sure that there is where to read.
func (r *h2Reader) space() {
	switch {
	case r.r == r.w && r.c.alone():
		r.r, r.w = 0, 0
	case len(r.c.b)-r.w < h2MaxFrame/2:
		n := newChunk()
		r.w = copy(n.b[:], r.c.b[r.r:r.w])
		r.r = 0
		r.c.release()
		r.c = n
	}
}

func (r *h2Reader) parse() error {
	h := r.h
	for {
		if r.left > 0 {
			n := min(r.left, r.w-r.r)
			if n == 0 {
				return nil
			}
			r.left -= n
			useful := n
			if over := r.pad - r.left; over > 0 { // the end of it is padding
				useful = max(0, n-over)
			}
			h.deliver(r.stream, r.c, r.c.b[r.r:r.r+useful], n-useful, r.ends && r.left == 0)
			r.r += n
			continue
		}
		b := r.c.b[r.r:r.w]
		if len(b) < h2Head {
			return nil
		}
		size, kind, flags := int(b[0])<<16|int(b[1])<<8|int(b[2]), b[3], b[4]
		id := binary.BigEndian.Uint32(b[5:]) & h2MaxWindow
		if size > h2MaxFrame && kind != h2Data { // data may be longer, the usual server has allowed that
			return h2Error("a frame is too long")
		}
		if r.blockID != 0 && kind != h2Continuation {
			return h2Error("headers without an end")
		}
		if kind == h2Data {
			skip := 0
			r.pad = 0
			if flags&h2Padded != 0 {
				if len(b) < h2Head+1 {
					return nil
				}
				skip, r.pad = 1, int(b[h2Head])
			}
			if size < skip+r.pad {
				return h2Error("the padding is too long")
			}
			h.mu.Lock()
			r.stream = h.streams[id]
			known := h.known(id)
			h.mu.Unlock()
			if !known {
				return h2Error("data of a stream that was not opened")
			}
			r.r += h2Head + skip
			r.left, r.ends = size-skip, flags&h2End != 0
			if r.left == 0 {
				h.deliver(r.stream, nil, nil, skip, r.ends)
			}
			continue
		}
		if len(b) < h2Head+size {
			if len(r.c.b)-r.r < h2Head+size { // it does not fit behind what is here
				n := newChunk()
				r.w = copy(n.b[:], b)
				r.r = 0
				r.c.release()
				r.c = n
			}
			return nil
		}
		if err := r.control(kind, flags, id, b[h2Head:h2Head+size]); err != nil {
			return err
		}
		r.r += h2Head + size
	}
}

// known tells a stream that is over from one that never was; h.mu is held.
func (h *h2Conn) known(id uint32) bool {
	if h.streams[id] != nil {
		return true
	}
	return id != 0 && id%2 == 1 && id < h.next
}

func (r *h2Reader) control(kind, flags byte, id uint32, p []byte) error {
	h := r.h
	switch kind {
	case h2Headers:
		if flags&h2Padded != 0 {
			if len(p) < 1 || len(p) < 1+int(p[0]) {
				return h2Error("the padding is too long")
			}
			p = p[1 : len(p)-int(p[0])]
		}
		if flags&h2WithWeight != 0 {
			if len(p) < 5 {
				return h2Error("the headers are too short")
			}
			p = p[5:]
		}
		if flags&h2EndHeaders == 0 {
			r.block, r.blockID, r.blockF = append(r.block[:0], p...), id, flags
			return nil
		}
		return h.gotHeaders(id, flags, p)
	case h2Continuation:
		if id == 0 || id != r.blockID || len(r.block)+len(p) > h2MaxHeaders {
			return h2Error("headers do not go on like this")
		}
		r.block = append(r.block, p...)
		if flags&h2EndHeaders == 0 {
			return nil
		}
		r.blockID = 0
		return h.gotHeaders(id, r.blockF, r.block)
	case h2Reset:
		if len(p) != 4 {
			return h2Error("a reset has a wrong length")
		}
		h.mu.Lock()
		if s := h.streams[id]; s != nil {
			delete(h.streams, id)
			h.freeAt = time.Now()
			if code := binary.BigEndian.Uint32(p); s.ended && code == h2NoError {
				s.closed = true // it has all it needs, what was said before stays
			}
			s.fail(fmt.Errorf("HTTP/2: the stream was reset: %w", io.ErrUnexpectedEOF))
		}
		h.mu.Unlock()
	case h2Settings:
		if flags&h2End != 0 {
			return nil
		}
		if err := h.gotSettings(p); err != nil {
			return err
		}
		return h.reply(func() error { return h.control(h2Settings, h2End, 0, nil) })
	case h2Ping:
		if len(p) != 8 {
			return h2Error("a ping has a wrong length")
		}
		if flags&h2End == 0 {
			back := bytes.Clone(p)
			return h.reply(func() error { return h.control(h2Ping, h2End, 0, back) })
		}
		h.mu.Lock()
		if c := h.pings[[8]byte(p)]; c != nil {
			close(c)
			delete(h.pings, [8]byte(p))
		}
		h.mu.Unlock()
	case h2GoAway:
		if len(p) < 8 {
			return h2Error("a farewell is too short")
		}
		last := binary.BigEndian.Uint32(p) & h2MaxWindow
		h.mu.Lock()
		h.going = true
		for id, s := range h.streams {
			if id > last {
				s.fail(errClosing)
				delete(h.streams, id)
			}
		}
		h.mu.Unlock()
	case h2WindowUpdate:
		if len(p) != 4 {
			return h2Error("a window has a wrong length")
		}
		n := int64(binary.BigEndian.Uint32(p) & h2MaxWindow)
		h.mu.Lock()
		defer h.mu.Unlock()
		if id == 0 {
			if h.send += n; h.send > h2MaxWindow {
				return h2Error("the window is too large")
			}
			h.wake()
		} else if s := h.streams[id]; s != nil {
			if s.send += n; s.send > h2MaxWindow {
				return h2Error("the window is too large")
			}
			s.room.Broadcast()
		}
	case h2Push:
		return h2Error("nobody asked for a push")
	}
	return nil
}

func (h *h2Conn) gotSettings(p []byte) error {
	if len(p)%6 != 0 {
		return h2Error("the settings have a wrong length")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for ; len(p) > 0; p = p[6:] {
		value := binary.BigEndian.Uint32(p[2:])
		switch binary.BigEndian.Uint16(p) {
		case h2SetStreams:
			h.limit = value
		case h2SetWindow:
			if value > h2MaxWindow {
				return h2Error("the window is too large")
			}
			for _, s := range h.streams {
				s.send += int64(value) - h.start
			}
			h.start = int64(value)
			h.wake()
		}
	}
	return nil
}

func (h *h2Conn) gotHeaders(id uint32, flags byte, block []byte) error {
	fields, err := h.dec.DecodeFull(block)
	if err != nil {
		return err
	}
	ends := flags&h2End != 0
	h.mu.Lock()
	s := h.streams[id]
	if h.client {
		defer h.mu.Unlock()
		if s == nil {
			if !h.known(id) {
				return h2Error("headers of a stream that was not opened")
			}
			return nil
		}
		if len(fields) > 0 && fields[0].Name == ":status" && len(fields[0].Value) == 3 && fields[0].Value[0] == '1' {
			return nil // more will come
		}
		if !s.answer {
			s.headers, s.answer = fields, true
		}
		if ends && s.err == nil {
			s.ended = true
			h.forget(s)
		}
		s.ready.Broadcast()
		return nil
	}
	if s != nil { // the end of a request with trailers
		s.ended = s.ended || ends && s.err == nil
		h.forget(s)
		s.ready.Broadcast()
		h.mu.Unlock()
		return nil
	}
	if id%2 == 0 || id < h.next {
		known := h.known(id)
		h.mu.Unlock()
		if known {
			return nil // it was cancelled
		}
		return h2Error("the numbers of streams go wrong")
	}
	h.next = id + 1
	if h.going || h.most > 0 && len(h.streams) >= h.most {
		h.mu.Unlock()
		return h.reply(func() error { return h.control(h2Reset, 0, id, binary.BigEndian.AppendUint32(nil, h2Refused)) })
	}
	s = h.stream(id)
	s.ended = ends
	h.mu.Unlock()
	h.accept(s, fields)
	return nil
}

// deliver gives a part of a data frame to its stream. idle bytes of padding count for the
// windows too.
func (h *h2Conn) deliver(s *h2Stream, c *chunk, b []byte, idle int, ends bool) {
	lost := idle
	h.mu.Lock()
	if h.held += int64(idle + len(b)); h.held > h.windows.conn {
		h.mu.Unlock()
		h.fail(h2Error("more data than the window allows"))
		return
	}
	if s == nil {
		h.mu.Unlock()
		h.read(nil, lost+len(b))
		return
	}
	switch {
	case s.err != nil || s.ended || s.left:
		lost += len(b)
	case len(b) > 0:
		s.pieces = append(s.pieces, c.piece(b))
	}
	if ends && s.err == nil { // or data was dropped, and the end would look clean
		s.ended = true
		h.forget(s)
	}
	s.ready.Broadcast()
	h.mu.Unlock()
	h.read(nil, lost)
}

// speed returns what the line has carried lately, in bytes per second, 0 if not known.
func (h *h2Conn) speed() float64 {
	if h.pace == nil {
		return 0
	}
	return h.pace.speed()
}

// line tells what is known about the way of this pipe.
func (s *h2Stream) line() (conn any, speed float64, rtt time.Duration) {
	if s.h.pace == nil {
		return s.h, 0, 0
	}
	return s.h, s.h.pace.speed(), s.h.pace.roundTrip()
}

// goAway asks the other side for no more streams.
func (h *h2Conn) goAway() {
	h.mu.Lock()
	last := h.next - 1
	h.going = true
	h.mu.Unlock()
	b := binary.BigEndian.AppendUint32(nil, last)
	_ = h.control(h2GoAway, 0, 0, binary.BigEndian.AppendUint32(b, h2NoError))
}

// silentFor tells for how long there have been no streams.
func (h *h2Conn) silentFor() time.Duration {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.streams) > 0 {
		return 0
	}
	return time.Since(h.freeAt)
}
