package placebo

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// ClientConfig describes a server and how to reach it.
type ClientConfig struct {
	Addresses []string // host:port of the same server, best first
	QUIC      []string // the same for HTTP/3, may be empty
	Name      string   // in TLS
	Key       Key
	Pin       Pin            // the zero value means the usual check of the certificate
	Roots     *x509.CertPool // for the usual check, nil means those of the system

	Browser     string    // a family or BrowserAuto, which is the default
	Browsers    []Browser // newer captures than the built-in ones, the newest first
	Connections int       // at most, 2 by default: big transfers go through one of their own

	// Dial is the way to the network, a net.Dialer by default. A program that catches
	// all traffic of a device has to lead these connections past itself.
	Dial func(ctx context.Context, network, address string) (net.Conn, error)

	// Event may be nil. It must return soon and not call the client.
	Event func(Event)

	Tuning *ClientTuning // nil means the defaults
}

// ClientFrom returns the config for a link.
func ClientFrom(l Link) ClientConfig {
	return ClientConfig{Addresses: l.Addresses, QUIC: l.QUIC, Name: l.Name, Key: l.Key, Pin: l.Pin, Browser: l.Browser}
}

// ClientTuning has internal numbers. Any version may change or drop them.
type ClientTuning struct {
	Connect   time.Duration // TCP, and then TLS
	Hurry     time.Duration // the next address is tried without waiting for this one to fail
	HurryQUIC time.Duration // the same while HTTP/3 is being tried
	Silence   time.Duration // no answer to what we sent: ask with a ping
	Ping      time.Duration // no answer to the ping: the connection is frozen
	Penalty   time.Duration // how long a frozen address is avoided
	KeepQUIC  time.Duration // silence before a sign of life in HTTP/3 while streams are open
	Idle      time.Duration // close a connection nobody uses
	Spacing   time.Duration // between extra connections
	Tick      time.Duration // between looks at a connection
	Pause     time.Duration // a stream silent for longer starts counting anew
	Heavy     int64         // bytes without a pause that make a big transfer
	HeavyQUIC int64         // of all streams in HTTP/3, before the big ones leave it
	Doubt     time.Duration // how long it waits for one that has to prove it is alive
	Again     time.Duration // before the servers are tried once more, longer after every failure
}

// DefaultClientTuning returns the numbers used without ClientConfig.Tuning.
func DefaultClientTuning() ClientTuning {
	return ClientTuning{
		Connect: 5 * time.Second, Hurry: 1500 * time.Millisecond, HurryQUIC: 300 * time.Millisecond, Silence: 3 * time.Second, Ping: 3 * time.Second,
		Penalty:  5*time.Minute + 10*time.Second, // a freeze was measured to last 5 minutes
		KeepQUIC: 15 * time.Second,
		Idle:     90 * time.Second, Spacing: 10 * time.Second, Tick: 500 * time.Millisecond,
		Pause: 2 * time.Second, Heavy: 1 << 20, HeavyQUIC: 4 << 20, Doubt: time.Second,
		Again: 200 * time.Millisecond,
	}
}

// Client keeps connections to one server and opens streams through them. All its
// methods may be called at the same time.
type Client struct {
	cfg  ClientConfig
	pool *pool
}

// NewClient checks the config. Connections are opened when they are needed.
func NewClient(cfg ClientConfig) (*Client, error) {
	if len(cfg.Addresses) == 0 {
		return nil, errors.New("no address of the server")
	}
	for _, a := range slices.Concat(cfg.Addresses, cfg.QUIC) {
		if _, _, err := net.SplitHostPort(a); err != nil {
			return nil, err
		}
	}
	if !validHost(cfg.Name) {
		return nil, errors.New("no name of the server")
	}
	if cfg.Key == (Key{}) {
		return nil, errors.New("no key")
	}
	if cfg.Browser == "" {
		cfg.Browser = BrowserAuto
	}
	if !knownBrowser(cfg.Browser) {
		return nil, errors.New("unknown browser " + cfg.Browser)
	}
	for _, b := range cfg.Browsers {
		if err := b.check(); err != nil {
			return nil, err
		}
	}
	if cfg.Connections <= 0 {
		cfg.Connections = 2
	}
	if cfg.Dial == nil {
		cfg.Dial = new(net.Dialer).DialContext
	}
	if cfg.Event == nil {
		cfg.Event = func(Event) {}
	}
	tuning := DefaultClientTuning()
	if cfg.Tuning != nil {
		tuning = *cfg.Tuning
	}
	cfg.Tuning = &tuning
	cfg.Addresses, cfg.QUIC = slices.Clone(cfg.Addresses), slices.Clone(cfg.QUIC)
	return &Client{cfg: cfg, pool: newPool(cfg)}, nil
}

// Close breaks all connections. Nothing opens any more.
func (c *Client) Close() error {
	c.pool.close()
	return nil
}

// Moved tells that the device has moved to another network. All connections are
// broken, and addresses that were frozen in the old network get another chance.
func (c *Client) Moved() { c.pool.reset() }

// Warm opens a connection in advance, so that the first stream does not wait.
func (c *Client) Warm(ctx context.Context) error { return c.pool.warm(ctx) }

// Status tells what the client is doing now.
func (c *Client) Status() Status { return c.pool.status() }

// DialContext connects to an address through the server like net.Dialer does. The
// network is "tcp" or "udp". Every Read and Write of a UDP connection is a datagram.
//
// After a write timeout the connection can not be used any more, like in crypto/tls.
func (c *Client) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	r, err := newRequest(network, address)
	if err == nil {
		var s *stream
		if s, err = c.open(ctx, r, nil); err == nil {
			return newConn(s, r), nil
		}
	}
	return nil, &net.OpError{Op: "dial", Net: network, Addr: endpoint{network, address}, Err: err}
}

// Splice connects an application to an address through the server and carries data
// until the address has nothing more to say. This is faster than DialContext: a TLS
// handshake of the application leaves together with the request.
//
// A nil error means a clean end. After any other the program should break the
// connection of the application and not close it as usual, see net.TCPConn.SetLinger.
// Closing it is up to the program in both cases.
//
// For "udp" every Read and Write of app has to be a datagram. When datagrams have to
// wait, old ones are dropped. A flow ends after two minutes of silence, and with an
// error if there was no answer at all. The last Read of app may still be going on when
// Splice returns, so if app is used again, one more datagram is lost.
func (c *Client) Splice(ctx context.Context, app net.Conn, network, address string) error {
	r, err := newRequest(network, address)
	if err != nil {
		return err
	}
	if r.kind == kindUDP {
		return c.spliceUDP(ctx, app, r)
	}
	g := greet(app)
	s, err := c.open(ctx, r, g)
	if err != nil {
		return err
	}
	defer s.Close()
	defer context.AfterFunc(ctx, func() { s.Close() })()
	go func() {
		if err := g.sendRest(&s.out); err != nil {
			s.Close()
			return
		}
		_ = s.CloseWrite()
	}()
	_, err = s.in.WriteTo(app)
	var here writeError
	if errors.As(err, &here) {
		return here.error
	}
	return err
}

// Check downloads so many bytes (up to 1 MiB) made up by the server and returns how
// long it took. It shows that data passes, not only that the server answers.
func (c *Client) Check(ctx context.Context, size int) (time.Duration, error) {
	if size < 0 || size > maxCheck {
		return 0, errors.New("a check is limited to 1 MiB")
	}
	start := time.Now()
	s, err := c.open(ctx, request{version: newestVersion, kind: kindCheck, size: uint32(size)}, nil)
	if err != nil {
		return 0, err
	}
	defer s.Close()
	defer context.AfterFunc(ctx, func() { s.Close() })()
	n, err := s.in.WriteTo(io.Discard)
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	if err == nil && n != int64(size) {
		err = because(ReasonBroken, io.ErrUnexpectedEOF)
	}
	return time.Since(start), err
}

const attempts = 3

// open opens a stream for an application that may have sent something already. Only
// its handshake goes out before the answer, so a frozen connection can be replaced
// here without anybody noticing.
func (c *Client) open(ctx context.Context, r request, app opening) (*stream, error) {
	var last error
	for range attempts {
		m := &meter{udp: r.kind == kindUDP}
		conn, err := c.pool.take(ctx, m)
		if errors.Is(err, errMoved) {
			last = err
			continue
		}
		if err != nil {
			return nil, err
		}
		s, err := c.request(ctx, conn, m, r, app)
		if err == nil {
			return s, nil
		}
		if ReasonOf(err) != "" || ctx.Err() != nil { // the server has answered
			return nil, err
		}
		last = err
	}
	return nil, because(ReasonServer, last)
}

// stream carries one TCP connection or UDP flow.
type stream struct {
	*flow
	client  *Client
	id      streamID // empty if it can not move
	meter   *meter
	carrier *carrier // that it began in
	local   net.Addr
	ending  sync.Once
	moving  atomic.Bool
	moved   atomic.Bool // that works once
	counted atomic.Bool // as a big transfer where it has moved to

	mu    sync.Mutex
	other *carrier                // that it goes on in
	now   atomic.Pointer[carrier] // the same once it is there, or nil
	ended bool
}

func (s *stream) Close() error {
	err := s.flow.Close()
	s.ending.Do(func() {
		s.mu.Lock()
		s.ended = true
		other := s.other
		s.mu.Unlock()
		s.client.pool.release(s.carrier, s.meter)
		if other != nil {
			s.client.pool.release(other, s.meter)
		}
	})
	return err
}

// goTo asks the server to go on in another connection, where the stream has a place
// already. If that does not work out, it gives the place back.
func (s *stream) goTo(c *carrier) {
	s.mu.Lock()
	s.other = c
	ended := s.ended
	s.mu.Unlock()
	if ended || !s.ask(c) {
		s.client.pool.release(c, s.meter)
		if !s.mayMove() { // the server did not want it, which may change
			time.AfterFunc(4*settles, func() { s.moving.Store(false) })
		}
		return
	}
	s.now.Store(c)
	s.moved.Store(true)
}

// received is called for everything that comes. Whether it is better to move is known to
// the server, which sends it.
func (s *stream) received(n int) {
	c := s.place()
	if s.isBig(c, &s.meter.down, &c.down, n) {
		s.move()
	}
	if c != s.carrier && s.carrier.quic() {
		s.client.pool.learn(s.carrier.down.speed(), c.down.speed())
	}
}

// place is the connection that carries the stream now.
func (s *stream) place() *carrier {
	if c := s.now.Load(); c != nil {
		return c
	}
	return s.carrier
}

// sent is called for everything that goes.
func (s *stream) sent(n int) {
	c := s.place()
	if s.isBig(c, &s.meter.up, &c.up, n) {
		if w, ok := s.carrier.way.(*h3Way); !ok || !uploadStays(w.quic, &c.up) {
			s.move()
		}
	}
}

// isBig counts and tells if the stream is a big transfer that does not belong here.
//
// HTTP/3 costs more work, but a new TCP connection needs some round trips to get up to
// speed. So a transfer leaves only when it has gone on for so long that this does not
// matter much, together with the others next to it. When many share a slow line, each of them
// gets little and is still a part of something big. And where TCP is known to be much faster,
// there is nothing to wait for.
func (s *stream) isBig(c *carrier, own, all *run, n int) bool {
	t := s.client.pool.t
	bytes, together := own.add(n, t.Pause), all.add(n, t.Pause)
	long := startsWorth * c.rtt
	switch {
	case s.id == (streamID{}) || s.meter.udp || bytes < t.Heavy/partOfHeavy:
		return false
	case !c.quic():
		return bytes >= t.Heavy
	case s.client.pool.knowsFaster():
		return true
	}
	if all.grows.Load() && all.lasts() < startsMost*c.rtt {
		return false // the end of the line is not known yet, and that decides about the place
	}
	return together >= t.HeavyQUIC && all.lasts() >= long && (bytes >= t.Heavy || own.lasts() >= max(long, partLasts))
}

// What a stream has to carry itself when it counts together with others, and for how long: a page
// with many pictures is over sooner.
const (
	partOfHeavy = 8
	partLasts   = 500 * time.Millisecond
)

// startsWorth is how many round trips a transfer has to last before it may change to a
// connection that starts anew.
const (
	startsWorth = 10
	startsMost  = 30 // by then every line is full
)

func (s *stream) move() {
	if s.moving.CompareAndSwap(false, true) {
		go s.goOn()
	} else if s.moved.Load() && s.counted.CompareAndSwap(false, true) { // it was small when it moved
		s.mu.Lock()
		c := s.other
		s.mu.Unlock()
		s.client.pool.stays(c, s.meter)
	}
}

// settles is when a big transfer that has stayed asks for a better place again.
const settles = 500 * time.Millisecond

// goOn finds a better place for a stream that has turned out to be a big transfer. A lost
// packet or a full queue there does not stop the others.
func (s *stream) goOn() {
	switch c := s.client.pool.place(s.carrier, s.meter); c {
	case nil:
		time.AfterFunc(s.client.pool.t.Spacing, func() { s.moving.Store(false) }) // maybe later
	case s.carrier:
		s.mu.Lock()
		ended := s.ended
		s.mu.Unlock()
		if ended { // while this was going on
			s.client.pool.release(c, s.meter)
			return
		}
		time.AfterFunc(settles, func() { s.moving.Store(false) }) // the line may turn out to be wide
	default:
		s.goTo(c)
	}
}

// ask tells the server to go on in another connection.
func (s *stream) ask(c *carrier) bool {
	if !s.promise() {
		return false
	}
	isFaster := s.carrier.quic() && s.client.pool.knowsFaster()
	cookie, signature := request{version: newestVersion, kind: kindGoOn, stream: s.id, faster: isFaster}.seal(s.client.cfg.Key, c.binding)
	p, err := c.way.open(cookie)
	if err != nil {
		s.refuse() // the server has not heard of it
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.client.pool.t.Silence+s.client.pool.t.Ping)
	defer cancel()
	fields, err := p.wait(ctx)
	if err != nil {
		s.lost() // whether the server has moved is not known
		p.cancel()
		return false
	}
	if err := checkAnswer(fields, s.client.cfg.Key, c.binding, signature); err != nil {
		s.refuse()
		p.cancel()
		// The server sees lost packets and takes the line for a bad one, where TCP is worse. Or the network does that to QUIC.
		return ReasonOf(err) == ReasonUnsupported && !isFaster && s.carrier.quic() && s.client.isFaster(c, s.carrier) && s.ask(c)
	}
	together(s.first(), p, isFaster)
	if !s.flow.goOn(p) {
		p.cancel()
		return false
	}
	return true
}

func (c *Client) request(ctx context.Context, conn *carrier, m *meter, r request, app opening) (*stream, error) {
	if r.kind == kindTCP || r.kind == kindUDP && !conn.quic() { // datagrams do not hold up each other there
		_, _ = rand.Read(r.stream[:])
	}
	cookie, signature := r.seal(c.cfg.Key, conn.binding)
	p, err := conn.way.open(cookie)
	if err != nil {
		c.pool.release(conn, m)
		return nil, err
	}
	s := &stream{flow: newFlow(p), client: c, id: r.stream, meter: m, carrier: conn, local: conn.local}
	s.in.count, s.out.count = s.received, s.sent
	s.left = func() { c.pool.release(conn, m) }
	answered, early := make(chan struct{}), make(chan bool, 1)
	go func() { early <- app != nil && app.sendEarly(&s.out, answered) }()
	fields, err := p.wait(ctx)
	close(answered)
	if err == nil {
		err = checkAnswer(fields, c.cfg.Key, conn.binding, signature)
	}
	if err != nil {
		s.Close()
		<-early // the next attempt sends the same
		return nil, err
	}
	if <-early {
		app.wasSent()
	}
	c.pool.enter(s)
	return s, nil
}
