package placebo

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2/hpack"

	quic "github.com/only-ports/placebo/internal/uquic"
	"github.com/only-ports/placebo/internal/uquic/http3"
)

// HTTP/3 carries everything but big transfers: a lost packet stops only the stream it
// belongs to, and datagrams are not repeated at all. Big transfers cost several times
// more there than in TCP, where the kernel does the work.

// ServeQUIC does for HTTP/3 what Serve does for the usual HTTPS. The socket should have
// the same port number.
func (s *Server) ServeQUIC(c net.PacketConn) error {
	tuning := s.cfg.Tuning
	h := &http3.Server{Handler: http.HandlerFunc(s.serveH3), TLSConfig: quicTLS(s.tls), EnableDatagrams: true, IdleTimeout: tuning.Idle,
		QUICConfig: &quic.Config{MaxIdleTimeout: 30 * time.Second, EnableDatagrams: true,
			MaxStreamReceiveWindow: 16 << 20, MaxConnectionReceiveWindow: uint64(serverWindows.conn)}, // the first ones are the usual
		ConnContext: func(ctx context.Context, q *quic.Conn) context.Context {
			v := s.welcome(q.RemoteAddr().String(), func() error { return q.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "") })
			state := q.ConnectionState().TLS
			v.binding, _ = state.ExportKeyingMaterial(bindingLabel, nil, bindingSize)
			context.AfterFunc(q.Context(), func() {
				s := q.ConnectionStats()
				v.in.Store(int64(s.BytesReceived))
				v.out.Store(int64(s.BytesSent))
				v.Close()
			})
			return context.WithValue(context.WithValue(ctx, visitorKey{}, v), quicKey{}, q)
		}}
	if a, ok := c.LocalAddr().(*net.UDPAddr); ok {
		value := `h3=":` + strconv.Itoa(a.Port) + `"; ma=2592000`
		s.alternative.Store(&value)
	}
	s.mu.Lock()
	s.quic = append(s.quic, h, c)
	s.mu.Unlock()
	if u, ok := c.(*net.UDPConn); ok {
		c = newPacketSocket(u, false, nil)
	}
	return h.Serve(c)
}

type (
	visitorKey struct{}
	quicKey    struct{}
)

// quicTLS makes a config of the usual one: QUIC has a TLS of its own here.
func quicTLS(c *tls.Config) *utls.Config {
	convert := func(cert *tls.Certificate) *utls.Certificate {
		return &utls.Certificate{Certificate: cert.Certificate, PrivateKey: cert.PrivateKey, OCSPStaple: cert.OCSPStaple,
			SignedCertificateTimestamps: cert.SignedCertificateTimestamps, Leaf: cert.Leaf}
	}
	out := &utls.Config{MinVersion: utls.VersionTLS13, NextProtos: []string{http3.NextProtoH3}}
	for i := range c.Certificates {
		out.Certificates = append(out.Certificates, *convert(&c.Certificates[i]))
	}
	if get := c.GetCertificate; get != nil {
		out.GetCertificate = func(h *utls.ClientHelloInfo) (*utls.Certificate, error) {
			hello := &tls.ClientHelloInfo{CipherSuites: h.CipherSuites, ServerName: h.ServerName, SupportedPoints: h.SupportedPoints,
				SupportedProtos: h.SupportedProtos, SupportedVersions: h.SupportedVersions, Conn: h.Conn}
			for _, x := range h.SupportedCurves {
				hello.SupportedCurves = append(hello.SupportedCurves, tls.CurveID(x))
			}
			for _, x := range h.SignatureSchemes {
				hello.SignatureSchemes = append(hello.SignatureSchemes, tls.SignatureScheme(x))
			}
			cert, err := get(hello)
			if err != nil || cert == nil {
				return nil, err
			}
			return convert(cert), nil
		}
	}
	return out
}

// serveH3 answers a request that came by HTTP/3.
func (s *Server) serveH3(w http.ResponseWriter, r *http.Request) {
	v, _ := r.Context().Value(visitorKey{}).(*visitor)
	streamer, ok := w.(http3.HTTPStreamer)
	if v == nil || v.binding == nil || !ok || r.Method != http.MethodPost {
		s.ServeHTTP(w, r)
		return
	}
	fields := []hpack.HeaderField{{Name: ":method", Value: r.Method}}
	for _, value := range r.Header["Cookie"] {
		fields = append(fields, hpack.HeaderField{Name: "cookie", Value: value})
	}
	sealed, ok := sealedIn(fields)
	var access Access
	if ok {
		access, ok = s.identify(v, sealed)
	}
	if !ok {
		s.ServeHTTP(w, r)
		return
	}
	q, _ := r.Context().Value(quicKey{}).(*quic.Conn)
	if q != nil && !v.trusted.Swap(true) {
		q.Trust(uint64(serverWindows.stream), uint64(serverWindows.conn), s.cfg.Tuning.Streams)
	}
	p := &h3Pipe{quic: q}
	var once sync.Once
	defer p.cancel()
	s.serve(r.Context(), p, access, v.binding, sealed, func(cookie string, end bool) error {
		w.Header().Set("Content-Type", answerType)
		w.Header().Set("Set-Cookie", cookie)
		w.WriteHeader(http.StatusOK)
		if err := http.NewResponseController(w).Flush(); err != nil {
			return err
		}
		once.Do(func() { p.start(streamer.HTTPStream()) })
		if end {
			return p.CloseWrite()
		}
		return nil
	})
}

// h3Stream is a stream of either side.
type h3Stream interface {
	io.ReadWriteCloser
	looseDatagrams
	CancelRead(quic.StreamErrorCode)
	CancelWrite(quic.StreamErrorCode)
}

type h3Pipe struct {
	ioPipe
	s        h3Stream
	quic     *quic.Conn
	finished atomic.Bool
}

func (p *h3Pipe) connection() *quic.Conn { return p.quic }

// line tells what is known about the way of this pipe.
func (p *h3Pipe) line() (conn any, speed float64, rtt time.Duration) {
	if p.quic == nil {
		return nil, 0, 0
	}
	s := p.quic.ConnectionStats()
	return p.quic, float64(s.Bandwidth), s.MinRTT
}

func (p *h3Pipe) start(s h3Stream) {
	p.s = s
	p.ioPipe = ioPipe{r: s, w: s}
}

func (p *h3Pipe) CloseWrite() error {
	if p.finished.Swap(true) {
		return nil
	}
	return p.s.Close()
}

// cancel ends the stream. What was sent before CloseWrite still arrives.
func (p *h3Pipe) cancel() {
	if p.s == nil {
		return
	}
	p.s.CancelRead(quic.StreamErrorCode(http3.ErrCodeNoError))
	if !p.finished.Swap(true) {
		p.s.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
	}
}

func (p *h3Pipe) loose() looseDatagrams { return p.s }

// together lets two connections share what they know about the speed of the line. Next to a
// big transfer the other connection could not measure it, and a page would come through
// slowly. And a big transfer that moves should not have to fill the queue to find it out. With isFaster the big one has more
// for itself than the other.
func together(small, big pipe, isFaster bool) {
	a, ok := small.(interface{ connection() *quic.Conn })
	b, ok2 := big.(*h2Stream)
	if !ok || !ok2 {
		return
	}
	if q := a.connection(); q != nil {
		known := q.ConnectionStats()
		if known.Limited || isFaster {
			return // that is the speed of a limit for QUIC, and the other one is too much for it
		}
		if b.h.pace != nil {
			b.h.pace.learn(float64(known.Bandwidth), known.MinRTT)
		}
		q.SetLineSpeed(b.h.speed)
	}
}

// looseDatagrams may be lost or change places.
type looseDatagrams interface {
	SendDatagram([]byte) error
	ReceiveDatagram(context.Context) ([]byte, error)
}

// mixedDatagrams go loose if they are small enough and through the stream otherwise.
type mixedDatagrams struct {
	framedDatagrams
	loose looseDatagrams
	in    chan []byte
	over  chan struct{} // closed when the stream has ended
	err   error         // why

	repeat repeater // of the writer
}

func newMixedDatagrams(framed framedDatagrams, loose looseDatagrams) *mixedDatagrams {
	m := &mixedDatagrams{framedDatagrams: framed, loose: loose, in: make(chan []byte, 64), over: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		defer cancel()
		defer close(m.over)
		b := make([]byte, maxFrameData)
		for {
			n, err := framed.readDatagram(b)
			if err != nil {
				m.err = err
				return
			}
			m.in <- append([]byte(nil), b[:n]...)
		}
	}()
	go func() {
		var seen sieve
		for {
			p, err := loose.ReceiveDatagram(ctx)
			if err != nil {
				return
			}
			for _, d := range seen.fresh(p) {
				select {
				case m.in <- d:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	return m
}

func (m *mixedDatagrams) readDatagram(p []byte) (int, error) {
	select {
	case d := <-m.in:
		return copy(p, d), nil
	default:
	}
	select {
	case d := <-m.in:
		return copy(p, d), nil
	case <-m.over:
		return 0, m.err
	}
}

func (m *mixedDatagrams) writeDatagram(p []byte) (int, error) {
	err := m.loose.SendDatagram(m.repeat.pack(p, time.Now()))
	var large *quic.DatagramTooLargeError
	if errors.As(err, &large) {
		return m.framedDatagrams.writeDatagram(p)
	}
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

// A loose datagram has a number, and may carry the one before it once more. For a call
// that makes a gap in the sound out of two losses in a row instead of one, and costs a
// few kilobytes a second. Nothing of it can be seen from outside: the packets are as many
// as before.
const (
	repeatUpTo   = 400                    // bytes, of both together
	repeatWithin = 100 * time.Millisecond // later it is of no use
	repeatBelow  = 200                    // datagrams per second, more of them are a transfer
)

type repeater struct {
	number uint16
	last   []byte
	at     time.Time
	calm   float64 // seconds between datagrams, on average
}

func (r *repeater) pack(p []byte, now time.Time) []byte {
	r.number++
	b := binary.BigEndian.AppendUint16(make([]byte, 0, 6+len(p)+len(r.last)), r.number)
	b = append(binary.BigEndian.AppendUint16(b, uint16(len(p))), p...)
	passed := now.Sub(r.at)
	r.calm += (min(passed.Seconds(), 1) - r.calm) / 8
	if r.last != nil && passed < repeatWithin && r.calm > 1.0/repeatBelow && len(p)+len(r.last) <= repeatUpTo {
		b = append(binary.BigEndian.AppendUint16(b, uint16(len(r.last))), r.last...)
	}
	r.last, r.at = nil, now
	if len(p) < repeatUpTo {
		r.last = append([]byte{}, p...)
	}
	return b
}

// sieve lets every datagram through once.
type sieve struct {
	newest uint16
	seen   uint64 // the newest one is the lowest bit
	any    bool
}

// fresh returns what has not come before, the oldest first.
func (s *sieve) fresh(b []byte) [][]byte {
	if len(b) < 4 {
		return nil
	}
	number := binary.BigEndian.Uint16(b)
	b = b[2:]
	var out [][]byte
	for len(b) >= 2 {
		size := int(binary.BigEndian.Uint16(b))
		if b = b[2:]; size > len(b) {
			break
		}
		if s.first(number) {
			out = append(out, b[:size:size])
		}
		b = b[size:]
		number--
	}
	slices.Reverse(out)
	return out
}

func (s *sieve) first(number uint16) bool {
	if !s.any {
		s.any, s.newest, s.seen = true, number, 1
		return true
	}
	ahead := int16(number - s.newest)
	if ahead > 0 {
		s.newest = number
		if ahead >= 64 {
			s.seen = 0
		} else {
			s.seen <<= ahead
		}
		s.seen |= 1
		return true
	}
	if ahead <= -64 {
		return true // so late that nobody knows
	}
	bit := uint64(1) << -ahead
	known := s.seen&bit != 0
	s.seen |= bit
	return !known
}

// Where many packets are lost, TCP in the kernel does worse than QUIC here: it stops for a
// long time when a repeated packet is lost too. Up to some speed the work that QUIC makes
// is no trouble even for a small server.
const (
	muchLost = 0.005
	slowLine = 150e6 / 8 // bytes per second
)

// betterHere tells whether big transfers should stay in this connection. A client may have measured that TCP is faster.
var betterHere = func(q *quic.Conn, isTCPFaster bool) bool {
	if !kernelHasBBR() {
		return true
	}
	s := q.ConnectionStats()
	speed := float64(s.Bandwidth)
	// Some networks know QUIC and let only a little of it through. TCP may be much faster there, and is no worse when
	// the limit is for everything.
	if s.LineLoss > muchLost && speed < slowLine && !s.Limited && !isTCPFaster {
		return true
	}
	// A wide line is more than one connection of TCP can fill, but where the processor is the limit QUIC can not do it either.
	return speed*s.MinRTT.Seconds() > kernelHolds() && !isProcessorBusy()
}

// uploadStays is the same for what a client sends. Without BBR its TCP sends a third less after every lost packet and needs
// seconds to get back, but on a fast line that loses nothing it is several times cheaper than QUIC, whose limit there is
// the processor. A stream can not come back, so the line has to prove itself first.
func uploadStays(q *quic.Conn, up *run) bool {
	if kernelHasBBR() {
		return betterHere(q, false)
	}
	s := q.ConnectionStats()
	speed := up.average()
	if speed < slowLine {
		return true // there is nothing to win, and the line may get worse later
	}
	if speed*s.MinRTT.Seconds() > kernelHolds() { // or the kernel does not tell, and nothing would keep the queue short
		return true
	}
	return min(up.lasts(), s.Calm) < cubicRecovers(speed, s.MinRTT)
}

// cubicRecovers is how long the usual congestion control of TCP takes to get back to a speed after one loss (RFC 9438). If
// losses are rarer than that, it hardly notices them.
func cubicRecovers(speed float64, rtt time.Duration) time.Duration {
	const packet, cut, growth = 1400, 0.3, 0.4
	return time.Duration(math.Cbrt(speed*rtt.Seconds()/packet*cut/growth) * float64(time.Second))
}

// h3Way is a connection of a client.
type h3Way struct {
	quic    *quic.Conn
	http    *http3.ClientConn
	watch   *watch
	browser browser
	name    string
	asked   atomic.Bool
	free    func()

	remember func(rtt time.Duration)
}

func (w *h3Way) canOpen() bool { return w.quic.Context().Err() == nil }
func (w *h3Way) over() bool    { return w.quic.Context().Err() != nil }

func (w *h3Way) why() error { return context.Cause(w.quic.Context()) }

func (w *h3Way) Close() error {
	defer w.free()
	w.remember(w.quic.ConnectionStats().SmoothedRTT)
	return w.quic.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
}

// ping makes the server send something.
func (w *h3Way) ping(ctx context.Context) error {
	before := w.watch.in.Load()
	w.quic.Ping()
	for tick := time.NewTicker(10 * time.Millisecond); ; {
		select {
		case <-tick.C:
			if w.watch.in.Load() != before {
				return nil
			}
		case <-ctx.Done():
			return ctx.Err()
		case <-w.quic.Context().Done():
			return context.Cause(w.quic.Context())
		}
	}
}

func (w *h3Way) open(cookie string) (asked, error) {
	ctx, cancel := context.WithTimeout(w.quic.Context(), 5*time.Second)
	defer cancel()
	s, err := w.http.OpenRequestStream(ctx)
	if err != nil {
		return nil, err
	}
	r := (&http.Request{Method: http.MethodPost, Header: http.Header{}, Body: http.NoBody}).WithContext(context.Background())
	first := !w.asked.Swap(true) // browsers do not repeat themselves, they refer to what they have said
	for _, f := range w.browser.request(w.name, cookie) {
		if f.Name[0] != ':' && (first || f.Name == "cookie") {
			r.Header.Add(f.Name, f.Value)
		}
	}
	r.URL = &url.URL{Scheme: "https", Host: w.name, Path: "/"}
	r.Host = w.name
	if err := s.SendRequestHeader(r); err != nil {
		return nil, err
	}
	p := &h3Asked{h3Pipe: h3Pipe{quic: w.quic}, stream: s}
	p.start(s)
	return p, nil
}

type h3Asked struct {
	h3Pipe
	stream *http3.RequestStream
}

func (p *h3Asked) wait(ctx context.Context) ([]hpack.HeaderField, error) {
	stop := context.AfterFunc(ctx, func() { _ = p.stream.SetReadDeadline(time.Now()) })
	r, err := p.stream.ReadResponse()
	if !stop() && err == nil {
		err = ctx.Err()
	}
	if err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return nil, err
	}
	var fields []hpack.HeaderField
	for _, v := range r.Header["Set-Cookie"] {
		fields = append(fields, hpack.HeaderField{Name: "set-cookie", Value: v})
	}
	return fields, nil
}

// watchedPackets is the socket of a client that a program has made in its own way.
type watchedPackets struct {
	net.Conn // connected to the server
	watch    *watch
}

func (c *watchedPackets) ReadFrom(p []byte) (int, net.Addr, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.watch.got(n)
	}
	return n, c.Conn.RemoteAddr(), err
}

func (c *watchedPackets) WriteTo(p []byte, _ net.Addr) (int, error) {
	c.watch.sent(len(p))
	return c.Conn.Write(p)
}

// openQUIC opens a connection by HTTP/3.
func (p *pool) openQUIC(ctx context.Context, addr string) (*carrier, error) {
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, p.t.Connect)
	defer cancel()
	raw, err := p.cfg.Dial(ctx, "udp", addr)
	if err != nil {
		return nil, err
	}
	w := &watch{}
	var packets net.PacketConn = &watchedPackets{raw, w}
	if u, ok := raw.(*net.UDPConn); ok {
		packets = newPacketSocket(u, true, w)
	}
	spec, err := quicSpec(time.Duration(p.quicRTT.Load()))
	if err != nil {
		raw.Close()
		return nil, err
	}
	t := &quic.UTransport{Transport: &quic.Transport{Conn: packets}, QUICSpec: &spec}
	free := func() { t.Close(); raw.Close() }
	c := p.tlsConfig()
	c.NextProtos = []string{http3.NextProtoH3}
	q, err := t.Dial(ctx, raw.RemoteAddr(), c, &quic.Config{MaxIdleTimeout: 30 * time.Second, HandshakeIdleTimeout: p.t.Connect, EnableDatagrams: true,
		InitialPacketSize: 1250, DisablePathMTUDiscovery: true, // like Chrome, who does not look for more
		InitialStreamReceiveWindow: 6 << 20, MaxStreamReceiveWindow: 16 << 20, InitialConnectionReceiveWindow: 15 << 20, MaxConnectionReceiveWindow: 24 << 20})
	if err != nil {
		free()
		var wrong *utls.CertificateVerificationError
		if errors.As(err, &wrong) {
			err = because(ReasonCertificate, wrong.Err)
		}
		return nil, err
	}
	state := q.ConnectionState().TLS
	binding, err := state.ExportKeyingMaterial(bindingLabel, nil, bindingSize)
	if err != nil {
		free()
		return nil, err
	}
	h := (&http3.Transport{EnableDatagrams: true, DisableCompression: true}).NewClientConn(q)
	way := &h3Way{quic: q, http: h, watch: w, browser: builtinBrowsers[0], name: p.cfg.Name, free: sync.OnceFunc(free),
		remember: func(rtt time.Duration) { p.quicRTT.Store(int64(rtt)) }}
	return p.opened(&carrier{rtt: q.ConnectionStats().MinRTT, addr: quicPrefix + addr, browser: BrowserChrome, watch: w, local: raw.LocalAddr(), hangUp: way.Close, way: way, binding: binding}, start), nil
}

// quicPrefix tells an address for HTTP/3 from one for the usual HTTPS.
const quicPrefix = "quic:"
