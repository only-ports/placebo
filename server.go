package placebo

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/http2"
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

	mu       sync.Mutex
	access   map[keyID]Access
	visitors map[*visitor]bool
	flows    map[string]int // open now, by Access.Name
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
	s := &Server{cfg: cfg, tls: cfg.TLS.Clone(), decoy: NewKey(), visitors: map[*visitor]bool{}, flows: map[string]int{}}
	if err := s.SetAccess(cfg.Access); err != nil {
		return nil, err
	}
	s.tls.MinVersion = max(s.tls.MinVersion, tls.VersionTLS12)
	for _, p := range []string{"http/1.1", "h2"} { // preferred first
		s.tls.NextProtos = slices.DeleteFunc(slices.Clone(s.tls.NextProtos), func(x string) bool { return x == p })
		s.tls.NextProtos = slices.Insert(s.tls.NextProtos, 0, p)
	}
	s.http = &http.Server{Handler: s, ReadHeaderTimeout: 20 * time.Second, IdleTimeout: tuning.Idle,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, visitorKey{}, c.(*tls.Conn).NetConn())
		},
		ErrorLog: log.New(io.Discard, "", 0)}
	err := http2.ConfigureServer(s.http, &http2.Server{MaxConcurrentStreams: uint32(tuning.Streams), IdleTimeout: tuning.Idle,
		MaxUploadBufferPerStream: 4 << 20, MaxUploadBufferPerConnection: 16 << 20})
	return s, err
}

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
	return s.http.Serve(tls.NewListener(visitorListener{ln, s}, s.tls))
}

// Close breaks all connections and makes Serve return http.ErrServerClosed.
func (s *Server) Close() error { return s.http.Close() }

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

// visitor is a connection. It belongs to nobody until it shows a known key.
type visitor struct {
	net.Conn
	server  *Server
	in, out atomic.Int64
	once    sync.Once // for binding
	binding []byte

	// Guarded by Server.mu.
	known bool
	key   keyID
	name  string
}

type visitorKey struct{}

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
	v := &visitor{Conn: c, server: l.server}
	l.server.mu.Lock()
	l.server.visitors[v] = true
	l.server.mu.Unlock()
	return v, nil
}

func (v *visitor) Read(p []byte) (int, error) {
	n, err := v.Conn.Read(p)
	v.in.Add(int64(n))
	return n, err
}

func (v *visitor) Write(p []byte) (int, error) {
	n, err := v.Conn.Write(p)
	v.out.Add(int64(n))
	return n, err
}

func (v *visitor) Close() error {
	s := v.server
	s.mu.Lock()
	here := s.visitors[v]
	delete(s.visitors, v)
	s.mu.Unlock()
	err := v.Conn.Close()
	if here && v.known {
		s.cfg.Event(Event{Kind: ClientLeft, Address: v.RemoteAddr().String(), Access: v.name, In: v.in.Load(), Out: v.out.Load()})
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
		s.cfg.Event(Event{Kind: ClientJoined, Address: v.RemoteAddr().String(), Access: a.Name})
	}
	return a, still
}

// ServeHTTP is for the HTTP server inside. Use Serve.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	v, _ := r.Context().Value(visitorKey{}).(*visitor)
	if v == nil || r.Method != http.MethodPost || r.ProtoMajor != 2 || r.TLS == nil || v.bind(r.TLS) == nil {
		s.cfg.Site.ServeHTTP(w, r)
		return
	}
	sealed, ok := readSealed(r)
	if !ok {
		s.cfg.Site.ServeHTTP(w, r)
		return
	}
	access, ok := s.identify(v, sealed)
	if !ok {
		s.cfg.Site.ServeHTTP(w, r)
		return
	}
	answer := func(err error) bool {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Set-Cookie", cookieName+"="+sealAnswer(access.Key, v.binding, sealed.signature, err))
		w.WriteHeader(http.StatusOK)
		return err == nil && http.NewResponseController(w).Flush() == nil
	}
	req, err := s.admit(access, sealed)
	if err != nil {
		answer(err)
		return
	}
	switch req.kind {
	case kindCheck:
		if answer(nil) {
			out := &frameWriter{w: w}
			_, _ = io.CopyN(out, zeroBytes{}, int64(req.size))
		}
		return
	case kindUDP:
		if !s.enter(access.Name) {
			answer(&Error{Reason: ReasonBusy})
			return
		}
		defer s.leave(access.Name)
	}
	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.Tuning.Dial)
	remote, err := s.cfg.Dial(ctx, access.Name, req.network(), req.address())
	cancel()
	if err != nil {
		answer(because(dialReason(err), err))
		return
	}
	defer remote.Close()
	// The client went away or its connection died.
	defer context.AfterFunc(r.Context(), func() { abort(remote) })()
	if answer(nil) {
		s.carry(w, r, req, remote)
	}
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

func (s *Server) carry(w http.ResponseWriter, r *http.Request, req request, remote net.Conn) {
	rc := http.NewResponseController(w)
	in, out := &frameReader{r: r.Body}, &frameWriter{w: w, flush: rc.Flush}
	if req.kind == kindUDP {
		relayDatagrams(out, in, remote, s.cfg.Tuning.FlowIdle, func() { _ = rc.SetWriteDeadline(time.Now()) })
		return
	}
	go func() {
		if _, err := io.Copy(remote, in); err != nil {
			abort(remote)
			return
		}
		if half, ok := remote.(interface{ CloseWrite() error }); ok {
			_ = half.CloseWrite()
		}
	}()
	buf := make([]byte, 2*maxFrameData)
	for {
		n, err := remote.Read(buf)
		if n > 0 {
			if _, err := out.Write(buf[:n]); err != nil {
				abort(remote) // the client has gone
				return
			}
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				_ = out.broken(ReasonFailed) // must not look complete
			}
			return
		}
	}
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
