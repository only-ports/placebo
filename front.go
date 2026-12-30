package placebo

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2/hpack"
)

// front lets the usual HTTP server talk to everybody who comes and looks at the first
// request. If that comes from somebody with a key, the connection goes on without the
// usual server. A stranger can not notice any of this: all he sees was made by it.
type front struct {
	*tls.Conn
	server  *Server
	visitor *visitor
	batch   *batchConn

	// Used by the reader only.
	buf   []byte
	pass  int  // of buf can go to the usual server
	open  bool // to a stranger, there is nothing to look for any more
	start bool // the preface has passed
	mine  bool // what follows in buf is a request from somebody with a key
	later bool // there is a request in buf that nobody has looked at

	settings [][]byte // of the client
	window   int64    // that the client has given to the connection

	// Reading must never wait for writing: the usual server would answer in another order.
	mu       sync.Mutex
	owed     int           // answers to settings and pings that the usual server has not sent yet
	settled  chan struct{} // closed when there are none
	writing  sync.Mutex    // for taken and outgoing
	taken    atomic.Bool
	outgoing h2Scanner
}

// HandshakeContext is called by the usual server.
func (f *front) HandshakeContext(ctx context.Context) error {
	if err := f.Conn.HandshakeContext(ctx); err != nil {
		return err
	}
	state := f.Conn.ConnectionState()
	f.visitor.state = state
	f.open = state.NegotiatedProtocol != "h2" || f.visitor.bind(&state) == nil
	return nil
}

func (f *front) Read(p []byte) (int, error) {
	for f.pass == 0 {
		if f.taken.Load() { // only the reader sets it
			return 0, io.EOF
		}
		if f.mine { // the usual server has read all that came before
			f.take()
			go f.server.serveOurs(f)
			continue
		}
		if f.open {
			return f.Conn.Read(p)
		}
		if f.later {
			f.later = false
			f.look()
			continue
		}
		b := make([]byte, h2MaxFrame)
		n, err := f.Conn.Read(b)
		f.buf = append(f.buf, b[:n]...)
		if n > 0 {
			f.look()
		}
		if err != nil && f.pass == 0 {
			f.pass, f.open = len(f.buf), true // the server may still want to see the rest
			if f.pass == 0 {
				return 0, err
			}
		}
	}
	n := copy(p, f.buf[:f.pass])
	f.buf, f.pass = f.buf[n:], f.pass-n
	return n, nil
}

// look finds out how much of buf the server may see.
func (f *front) look() {
	b := f.buf[f.pass:]
	stranger := func() { f.pass, f.open = len(f.buf), true }
	if !f.start {
		n := min(len(b), len(h2Preface))
		if string(b[:n]) != h2Preface[:n] {
			stranger()
			return
		}
		if n < len(h2Preface) {
			return
		}
		f.start = true
		f.pass += n
		b = b[n:]
	}
	for len(b) >= h2Head {
		size, kind, flags := int(b[0])<<16|int(b[1])<<8|int(b[2]), b[3], b[4]
		id := binary.BigEndian.Uint32(b[5:]) & h2MaxWindow
		if size > h2MaxFrame || kind != h2Settings && kind != h2WindowUpdate && kind != h2Ping && kind != h2Headers || kind == h2Headers && flags&h2EndHeaders == 0 {
			stranger()
			return
		}
		if len(b) < h2Head+size {
			return
		}
		p := b[h2Head : h2Head+size]
		switch {
		case kind == h2Headers && f.pass > 0: // the usual server gets the greeting first, without waiting for this
			f.later = true
			return
		case kind == h2Headers:
			fields, ok := headersOf(flags, p)
			if ok {
				ok = f.server.ours(f.visitor, fields)
			}
			if !ok {
				stranger()
				return
			}
			f.mine = true
			return
		case kind == h2Settings && flags&h2End == 0:
			if len(f.settings) == 4 { // nobody changes his mind that often
				stranger()
				return
			}
			f.settings = append(f.settings, append([]byte(nil), p...))
			f.owe()
		case kind == h2Ping && flags&h2End == 0: // the connection was opened long before its first request
			f.owe()
		case kind == h2WindowUpdate && id == 0 && size == 4:
			f.window += int64(binary.BigEndian.Uint32(p) & h2MaxWindow)
		}
		f.pass += h2Head + size
		b = b[h2Head+size:]
	}
}

func headersOf(flags byte, p []byte) ([]hpack.HeaderField, bool) {
	if flags&h2Padded != 0 {
		if len(p) < 1 || len(p) < 1+int(p[0]) {
			return nil, false
		}
		p = p[1 : len(p)-int(p[0])]
	}
	if flags&h2WithWeight != 0 {
		if len(p) < 5 {
			return nil, false
		}
		p = p[5:]
	}
	fields, err := hpack.NewDecoder(4096, nil).DecodeFull(p)
	return fields, err == nil
}

// owe notes that the server has to answer to settings or a ping.
func (f *front) owe() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.owed++; f.settled == nil {
		f.settled = make(chan struct{})
	}
}

// take takes the connection away once the server has said all it had to say.
func (f *front) take() {
	f.mu.Lock()
	settled := f.settled
	if f.owed == 0 {
		settled = nil
	}
	f.mu.Unlock()
	if settled != nil {
		select {
		case <-settled:
		case <-time.After(5 * time.Second): // the client does not read
		}
	}
	f.writing.Lock()
	defer f.writing.Unlock()
	f.taken.Store(true)
}

// Write is called by the server.
func (f *front) Write(p []byte) (int, error) {
	f.writing.Lock()
	defer f.writing.Unlock()
	if f.taken.Load() {
		return len(p), nil
	}
	n, err := f.Conn.Write(p)
	f.outgoing.scan(p[:n], func(kind, flags byte) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if (kind == h2Settings || kind == h2Ping) && flags&h2End != 0 && f.owed > 0 {
			if f.owed--; f.owed == 0 {
				close(f.settled)
				f.settled = nil
			}
		}
	})
	return n, err
}

// Close is called by the server when it is done.
func (f *front) Close() error {
	if f.taken.Load() {
		return nil
	}
	return f.Conn.Close()
}

// h2Scanner finds the beginnings of frames.
type h2Scanner struct {
	head []byte
	left int
}

func (s *h2Scanner) scan(p []byte, found func(kind, flags byte)) {
	for len(p) > 0 {
		if s.left > 0 {
			n := min(s.left, len(p))
			s.left -= n
			p = p[n:]
			continue
		}
		n := min(h2Head-len(s.head), len(p))
		s.head = append(s.head, p[:n]...)
		p = p[n:]
		if len(s.head) == h2Head {
			s.left = int(s.head[0])<<16 | int(s.head[1])<<8 | int(s.head[2])
			found(s.head[3], s.head[4])
			s.head = s.head[:0]
		}
	}
}

// ours tells whether a request comes from somebody with a key.
func (s *Server) ours(v *visitor, fields []hpack.HeaderField) bool {
	sealed, ok := sealedIn(fields)
	if ok {
		_, ok = s.identify(v, sealed)
	}
	return ok
}

// serveOurs goes on with a connection of a client that has a key.
func (s *Server) serveOurs(f *front) {
	v := f.visitor
	h := newH2Conn(f.Conn, f.batch, false, serverWindows)
	for _, p := range f.settings {
		if err := h.gotSettings(p); err != nil {
			h.fail(err)
			return
		}
	}
	h.send += f.window
	h.most = s.cfg.Tuning.Streams
	if err := h.write(h.widen(usualWindow)); err != nil {
		h.fail(err)
		return
	}
	h.accept = func(st *h2Stream, fields []hpack.HeaderField) { go s.request(v, st, fields) }
	stop := h.closeWhenIdle(s.cfg.Tuning.Idle)
	defer stop()
	h.run(f.buf)
}

// closeWhenIdle ends a connection that has had no streams for so long.
func (h *h2Conn) closeWhenIdle(limit time.Duration) (stop func()) {
	done := make(chan struct{})
	go func() {
		for {
			silent := h.silentFor()
			if silent >= limit {
				h.goAway()
				h.fail(errClosing)
				return
			}
			select {
			case <-time.After(limit - silent):
			case <-done:
				return
			}
		}
	}()
	return sync.OnceFunc(func() { close(done) })
}

// request serves one stream of a client that has shown a key.
func (s *Server) request(v *visitor, st *h2Stream, fields []hpack.HeaderField) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	st.onEnd(cancel)
	sealed, ok := sealedIn(fields)
	var access Access
	if ok {
		access, ok = s.identify(v, sealed)
	}
	if !ok {
		s.showSite(ctx, v, st, fields)
		return
	}
	s.serve(ctx, st, access, v.binding, sealed, func(cookie string, end bool) error {
		return st.respond([]hpack.HeaderField{{Name: ":status", Value: "200"}, {Name: "content-type", Value: answerType},
			{Name: "set-cookie", Value: cookie, Sensitive: true}, {Name: "date", Value: time.Now().UTC().Format(http.TimeFormat)}}, end)
	})
}

// showSite answers a request without a key that came through a connection with one.
func (s *Server) showSite(ctx context.Context, v *visitor, st *h2Stream, fields []hpack.HeaderField) {
	defer st.cancel()
	state := v.state
	r := (&http.Request{Proto: "HTTP/2.0", ProtoMajor: 2, Header: http.Header{}, Body: io.NopCloser(&frameless{st: st}), ContentLength: -1,
		RemoteAddr: v.address, TLS: &state}).WithContext(ctx)
	for _, f := range fields {
		switch f.Name {
		case ":method":
			r.Method = f.Value
		case ":authority":
			r.Host = f.Value
		case ":path":
			r.RequestURI = f.Value
		case ":scheme":
		default:
			r.Header.Add(f.Name, f.Value)
		}
	}
	u, err := url.ParseRequestURI(r.RequestURI)
	if err != nil {
		return
	}
	r.URL = u
	if n, err := strconv.ParseInt(r.Header.Get("Content-Length"), 10, 64); err == nil {
		r.ContentLength = n
	}
	w := &siteWriter{st: st, header: http.Header{}}
	s.ServeHTTP(w, r)
	w.WriteHeader(http.StatusOK)
	_ = st.CloseWrite()
}

// frameless reads the body of a request that has nothing to do with this protocol.
type frameless struct {
	st *h2Stream
	q  []piece
}

func (f *frameless) Read(p []byte) (int, error) {
	if len(f.q) == 0 {
		var err error
		if f.q, err = f.st.take(nil); err != nil {
			return 0, err
		}
	}
	n := copy(p, f.q[0].b)
	if f.q[0].b = f.q[0].b[n:]; len(f.q[0].b) == 0 {
		f.q[0].release()
		f.q = f.q[1:]
	}
	f.st.consumed(n)
	return n, nil
}

type siteWriter struct {
	st     *h2Stream
	header http.Header
	sent   bool
}

func (w *siteWriter) Header() http.Header { return w.header }

func (w *siteWriter) WriteHeader(status int) {
	if w.sent {
		return
	}
	w.sent = true
	fields := []hpack.HeaderField{{Name: ":status", Value: strconv.Itoa(status)}}
	for name, values := range w.header {
		for _, v := range values {
			fields = append(fields, hpack.HeaderField{Name: strings.ToLower(name), Value: v})
		}
	}
	_ = w.st.respond(fields, false)
}

func (w *siteWriter) Write(p []byte) (int, error) {
	w.WriteHeader(http.StatusOK)
	done := 0
	for done < len(p) {
		n, err := w.st.begin(1, min(len(p)-done, h2MaxPayload))
		if err != nil {
			return done, err
		}
		if err := w.st.end(w.st.frame(append(make([]byte, h2Head), p[done:done+n]...))); err != nil {
			return done, err
		}
		done += n
	}
	return done, nil
}
