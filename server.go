package placebo

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Access lets the owner of a key in.
type Access struct {
	Name  string    // for events and Dial. Several keys may share a name, for example while one replaces another
	Key   Key       // a key belongs to one access
	Until time.Time // from then on new streams are refused with ReasonEnded, open ones live on; zero means no end
}

// ServerConfig describes a server.
type ServerConfig struct {
	// TLS is the source of certificates, and optionally of more protocols for ALPN.
	TLS *tls.Config

	Access []Access // see also Server.SetAccess

	// Site is what strangers see, a small page by default.
	Site http.Handler

	// Dial connects to what a client asks for. The network is "tcp" or "udp", and for
	// "udp" every Read and Write of the connection is a datagram. If the connection has
	// the methods CloseWrite and SetLinger of net.TCPConn, they are used to tell the end
	// of data from a break.
	//
	// A connection that wraps another one may have a method Socket() net.Conn. It is asked before every Read and returns
	// the one inside as soon as that can be read directly, which is faster, and nil before.
	//
	// A client learns the reason of an error if it has one, see ReasonOf, and the usual
	// errors of package net are understood too. It is up to Dial to refuse addresses
	// that are nobody's business, such as those of the local network.
	Dial func(ctx context.Context, access, network, address string) (net.Conn, error)

	// Event may be nil. It must return soon and not call the server.
	Event func(Event)

	Tuning *ServerTuning // nil means the defaults
}

// ServerTuning has internal numbers. Any version may change or drop them.
type ServerTuning struct {
	Streams  int           // at once in a connection
	Flows    int           // of UDP at once for all with the same Access.Name: each keeps datagrams in memory
	FlowIdle time.Duration // without a datagram until a flow ends
	Dial     time.Duration // to connect to an address
	Idle     time.Duration // before a connection without streams is closed
}

// DefaultServerTuning returns the numbers used without ServerConfig.Tuning.
func DefaultServerTuning() ServerTuning {
	return ServerTuning{Streams: 250, Flows: 512, FlowIdle: udpIdle, Dial: 10 * time.Second, Idle: 3 * time.Minute}
}

// Server is a website that also carries the traffic of those who have a key. All its
// methods may be called at the same time.
type Server struct {
	cfg   ServerConfig
	http  *http.Server
	tls   *tls.Config
	decoy Key // checked when the key is not known, to take the same time

	alternative atomic.Pointer[string] // where HTTP/3 is, nil without it

	mu       sync.Mutex
	access   map[keyID]Access
	visitors map[*visitor]bool
	flows    map[string]int       // open now, by Access.Name
	named    map[streamName]*flow // those that can move
	quic     []io.Closer
}

// NewServer checks the config.
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.TLS == nil {
		return nil, errors.New("no source of certificates")
	}
	if cfg.Dial == nil {
		return nil, errors.New("no way to connect to addresses")
	}
	if cfg.Site == nil {
		cfg.Site = http.HandlerFunc(emptySite)
	}
	if cfg.Event == nil {
		cfg.Event = func(Event) {}
	}
	tuning := DefaultServerTuning()
	if cfg.Tuning != nil {
		tuning = *cfg.Tuning
	}
	cfg.Tuning = &tuning
	s := &Server{cfg: cfg, tls: cfg.TLS.Clone(), decoy: NewKey(), visitors: map[*visitor]bool{}, flows: map[string]int{}, named: map[streamName]*flow{}}
	if err := s.SetAccess(cfg.Access); err != nil {
		return nil, err
	}
	s.tls.MinVersion = max(s.tls.MinVersion, tls.VersionTLS12)
	for _, p := range []string{"http/1.1", "h2"} { // preferred first
		s.tls.NextProtos = slices.DeleteFunc(slices.Clone(s.tls.NextProtos), func(x string) bool { return x == p })
		s.tls.NextProtos = slices.Insert(s.tls.NextProtos, 0, p)
	}
	s.http = &http.Server{Handler: s, ReadHeaderTimeout: 20 * time.Second, IdleTimeout: tuning.Idle,
		ErrorLog: log.New(io.Discard, "", 0), TLSConfig: s.tls, // it only looks for h2 there
		HTTP2: &http.HTTP2Config{MaxConcurrentStreams: tuning.Streams}} // strangers see everything else as usual
	return s, nil
}

// serverWindows are for what clients send up. They hear of them once they have shown a key.
var serverWindows = h2Windows{stream: 6 << 20, conn: 24 << 20, report: 1 << 20, reportConn: 4 << 20}

func emptySite(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = io.WriteString(w, "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>Welcome</title><p>Nothing here yet.</html>\n")
}

// ListenTCP listens the way that suits long lossy routes best. Any other listener
// works too.
func ListenTCP(ctx context.Context, address string) (net.Listener, error) {
	lc := net.ListenConfig{Control: useBBR} // accepted connections inherit it
	return lc.Listen(ctx, "tcp", address)
}

// Serve accepts connections before TLS until Close. It may be called for several
// listeners at once and closes them in the end.
func (s *Server) Serve(ln net.Listener) error {
	return s.http.Serve(visitorListener{ln, s})
}

// Close breaks all connections and makes Serve return http.ErrServerClosed.
func (s *Server) Close() error {
	err := s.http.Close()
	s.mu.Lock()
	left := slices.Collect(maps.Keys(s.visitors))
	listeners := s.quic
	s.quic = nil
	s.mu.Unlock()
	for _, l := range listeners {
		l.Close()
	}
	for _, v := range left {
		v.Close()
	}
	return err
}

// SetAccess replaces the list of keys. Connections of those who are not in it any
// more break at once, nobody else notices. An error means that nothing has changed.
func (s *Server) SetAccess(list []Access) error {
	access := make(map[keyID]Access, len(list))
	for _, a := range list {
		if a.Key == (Key{}) {
			return fmt.Errorf("access %q has no key", a.Name)
		}
		id := a.Key.id()
		if _, ok := access[id]; ok {
			return fmt.Errorf("access %q has the key of another one", a.Name)
		}
		access[id] = a
	}
	s.mu.Lock()
	s.access = access
	var gone []*visitor
	for v := range s.visitors {
		if v.known {
			if a, ok := access[v.key]; !ok || a.Name != v.name {
				gone = append(gone, v)
			}
		}
	}
	s.mu.Unlock()
	for _, v := range gone {
		v.Close()
	}
	return nil
}

// visitor is somebody who has opened a connection. It belongs to nobody until it shows a
// known key.
type visitor struct {
	server  *Server
	address string
	hangUp  func() error
	in, out atomic.Int64
	once    sync.Once // for binding
	binding []byte
	state   tls.ConnectionState
	trusted atomic.Bool // a connection of HTTP/3 that may send more than a stranger

	// Guarded by Server.mu.
	known bool
	key   keyID
	name  string
}

// welcome adds a visitor to the list of those who are here.
func (s *Server) welcome(address string, hangUp func() error) *visitor {
	v := &visitor{server: s, address: address, hangUp: hangUp}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.visitors[v] = true
	return v
}

// Close hangs up on a visitor.
func (v *visitor) Close() error {
	s := v.server
	s.mu.Lock()
	here := s.visitors[v]
	delete(s.visitors, v)
	s.mu.Unlock()
	err := v.hangUp()
	if here && v.known {
		s.cfg.Event(Event{Kind: ClientLeft, Address: v.address, Access: v.name, In: v.in.Load(), Out: v.out.Load()})
	}
	return err
}

// bind returns what signatures of this connection cover, or nil if it can not
// carry any.
func (v *visitor) bind(state *tls.ConnectionState) []byte {
	v.once.Do(func() {
		if state.Version == tls.VersionTLS13 {
			v.binding, _ = state.ExportKeyingMaterial(bindingLabel, nil, bindingSize)
		}
	})
	return v.binding
}

// visitorConn is the connection of a visitor under TLS.
type visitorConn struct {
	*batchConn
	visitor *visitor
}

func (c visitorConn) Read(p []byte) (int, error) {
	n, err := c.batchConn.Read(p)
	c.visitor.in.Add(int64(n))
	return n, err
}

func (c visitorConn) Write(p []byte) (int, error) {
	n, err := c.batchConn.Write(p)
	c.visitor.out.Add(int64(n))
	return n, err
}

func (c visitorConn) Close() error { return c.visitor.Close() }

type visitorListener struct {
	net.Listener
	server *Server
}

func (l visitorListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	tune(c)
	v := l.server.welcome(c.RemoteAddr().String(), c.Close)
	b := &batchConn{Conn: c}
	return &front{Conn: tls.Server(visitorConn{b, v}, l.server.tls), server: l.server, visitor: v, batch: b}, nil
}

// identify checks who is asking. False means a stranger.
func (s *Server) identify(v *visitor, sealed sealedRequest) (Access, bool) {
	s.mu.Lock()
	a, ok := s.access[sealed.id]
	s.mu.Unlock()
	if !ok {
		a.Key = s.decoy
	}
	if !sealed.valid(a.Key, v.binding) || !ok {
		return Access{}, false
	}
	s.mu.Lock()
	_, still := s.access[sealed.id] // the list may have changed meanwhile
	still = still && s.visitors[v] && (!v.known || v.key == sealed.id)
	joined := still && !v.known
	if joined {
		v.known, v.key, v.name = true, sealed.id, a.Name
	}
	s.mu.Unlock()
	if joined {
		s.cfg.Event(Event{Kind: ClientJoined, Address: v.address, Access: a.Name})
	}
	return a, still
}

// ServeHTTP is for the HTTP server inside. Use Serve. Whoever comes here is a stranger.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h := s.alternative.Load(); h != nil {
		w.Header().Set("Alt-Svc", *h) // like every site with HTTP/3 does
	}
	s.cfg.Site.ServeHTTP(w, r)
}

// serve does what somebody with a key asks for. respond sends the headers of the answer.
func (s *Server) serve(ctx context.Context, p pipe, access Access, binding []byte, sealed sealedRequest, respond func(cookie string, end bool) error) {
	defer p.cancel()
	answer := func(err error) bool {
		return respond(cookieName+"="+sealAnswer(access.Key, binding, sealed.signature, err), err != nil) == nil && err == nil
	}
	req, err := s.admit(access, sealed)
	if err != nil {
		answer(err)
		return
	}
	f := newFlow(p)
	defer f.Close()
	switch req.kind {
	case kindGoOn:
		s.goOn(p, access, req, answer)
		return
	case kindCheck:
		if answer(nil) {
			_, _ = io.CopyN(&f.out, zeroBytes{}, int64(req.size))
			_ = f.CloseWrite()
		}
		return
	case kindUDP:
		if !s.enter(access.Name) {
			answer(&Error{Reason: ReasonBusy})
			return
		}
		defer s.leave(access.Name)
	}
	dctx, cancel := context.WithTimeout(ctx, s.cfg.Tuning.Dial)
	remote, err := s.cfg.Dial(dctx, access.Name, req.network(), req.address())
	cancel()
	if err != nil {
		answer(because(dialReason(err), err))
		return
	}
	defer remote.Close()
	if name := (streamName{sealed.id, req.stream}); req.stream != (streamID{}) && s.call(name, f) {
		defer s.uncall(name)
	}
	if req.kind == kindUDP {
		if answer(nil) {
			relayDatagrams(datagramsOf(f, p), remote, s.cfg.Tuning.FlowIdle, func() { f.Close() })
			_ = f.CloseWrite()
		}
		return
	}
	if answer(nil) {
		carry(f, remote)
	}
}

// streamName is what a stream is called by the owner of a key.
type streamName struct {
	key    keyID
	stream streamID
}

// call makes a flow known by a name, unless that is taken.
func (s *Server) call(name streamName, f *flow) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.named[name] != nil {
		return false
	}
	s.named[name] = f
	return true
}

func (s *Server) uncall(name streamName) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.named, name)
}

// goOn gives the pipe to a flow that is open already and waits until it is over.
func (s *Server) goOn(p pipe, access Access, req request, answer func(error) bool) {
	s.mu.Lock()
	f := s.named[streamName{access.Key.id(), req.stream}]
	s.mu.Unlock()
	if f == nil {
		answer(&Error{Reason: ReasonFailed})
		return
	}
	if from, ok := f.first().(*h3Pipe); ok && betterHere(from.quic, req.faster) {
		answer(&Error{Reason: ReasonUnsupported})
		return
	}
	if !f.promise() {
		answer(&Error{Reason: ReasonFailed})
		return
	}
	together(f.first(), p, req.faster)
	if answer(nil) && f.goOn(p) {
		<-f.done
	}
}

// carry serves a TCP connection on the side of the server.
func carry(f *flow, remote net.Conn) {
	go func() {
		if _, err := f.in.WriteTo(remote); err != nil {
			abort(remote)
			return
		}
		if half, ok := remote.(interface{ CloseWrite() error }); ok {
			_ = half.CloseWrite()
		}
	}()
	_, err := f.out.ReadFrom(remote)
	var gone writeError
	switch {
	case errors.As(err, &gone):
		abort(remote) // the client has left
		return
	case err != nil:
		_ = f.out.broken(ReasonFailed) // must not look complete
	}
	_ = f.CloseWrite()
}

// admit reads a request that has a valid signature.
func (s *Server) admit(access Access, sealed sealedRequest) (request, error) {
	if v := sealed.version(); v < oldestVersion || v > newestVersion {
		return request{}, &Error{Reason: ReasonVersion}
	}
	if !access.Until.IsZero() && !time.Now().Before(access.Until) {
		return request{}, &Error{Reason: ReasonEnded, Ended: access.Until}
	}
	return sealed.open()
}

// abort closes a connection so that the other side does not take a part of the data
// for all of it.
func abort(c net.Conn) {
	if l, ok := c.(interface{ SetLinger(int) error }); ok {
		_ = l.SetLinger(0)
	}
	c.Close()
}

func (s *Server) enter(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.flows[name] >= s.cfg.Tuning.Flows {
		return false
	}
	s.flows[name]++
	return true
}

func (s *Server) leave(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.flows[name]--; s.flows[name] == 0 {
		delete(s.flows, name)
	}
}

func dialReason(err error) Reason {
	if r := ReasonOf(err); r != "" {
		return r
	}
	var name *net.DNSError
	var slow net.Error
	switch {
	case errors.As(err, &name) && name.IsNotFound:
		return ReasonNoName
	case errors.Is(err, syscall.ECONNREFUSED):
		return ReasonRefused
	case errors.As(err, &slow) && slow.Timeout(), errors.Is(err, context.DeadlineExceeded):
		return ReasonTimeout
	}
	return ReasonUnreachable
}

type zeroBytes struct{}

func (zeroBytes) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}
