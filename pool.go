package placebo

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2/hpack"
)

// run measures what one direction of a stream moves without a pause.
type run struct {
	bytes, begun, last atomic.Int64

	// The last piece of it, and the best speed of one in bytes per second.
	pieceAt, pieceFrom, best atomic.Int64
	grows                    atomic.Bool // it was much faster than those before
}

// runPiece is long enough for what a lost packet has held up not to look like a fast line.
const (
	runPiece = 200 * time.Millisecond
	runGrows = 1.25
)

// add returns how many bytes it is by now.
func (r *run) add(n int, pause time.Duration) int64 {
	now := time.Now().UnixNano()
	if now-r.last.Swap(now) > int64(pause) {
		r.bytes.Store(0)
		r.begun.Store(now)
		r.pieceAt.Store(now)
		r.pieceFrom.Store(0)
		r.best.Store(0)
		r.grows.Store(true)
	}
	bytes := r.bytes.Add(int64(n))
	if at := r.pieceAt.Load(); now-at > int64(runPiece) && r.pieceAt.CompareAndSwap(at, now) {
		speed := float64(bytes-r.pieceFrom.Swap(bytes)) / time.Duration(now-at).Seconds()
		best := r.best.Load()
		r.grows.Store(speed > runGrows*float64(best))
		r.best.Store(max(best, int64(speed)))
	}
	return bytes
}

func (r *run) lasts() time.Duration { return time.Duration(r.last.Load() - r.begun.Load()) }

// average is in bytes per second. Unlike speed it does not take what has only filled buffers for the speed of the line.
func (r *run) average() float64 { return float64(r.bytes.Load()) / max(r.lasts().Seconds(), 1e-3) }

// speed is in bytes per second, 0 if it is too short to tell.
func (r *run) speed() float64 { return float64(r.best.Load()) }

// meter belongs to a stream.
type meter struct {
	udp      bool
	down, up run
	stream   *stream // once it is open; guarded by pool.mu
	big      bool    // counted as a big transfer, in the connection at; guarded by pool.mu
	at       *carrier
}

// grows tells if a stream is about to be a big transfer: it can move only once.
func (m *meter) grows(t ClientTuning) bool {
	recent := time.Now().Add(-t.Pause).UnixNano()
	for _, r := range []*run{&m.down, &m.up} {
		if !m.udp && r.bytes.Load() > t.Heavy/partOfHeavy && r.last.Load() > recent {
			return true
		}
	}
	return false
}

// way is a connection that takes requests.
type way interface {
	open(cookie string) (asked, error)
	canOpen() bool
	over() bool // it has ended or is about to
	why() error // after that
	ping(context.Context) error
	Close() error
}

// asked is a request on its way.
type asked interface {
	pipe
	wait(context.Context) ([]hpack.HeaderField, error) // for the headers of the answer
}

// watch remembers since when the other side owes us an answer.
type watch struct {
	waiting atomic.Int64 // unix nanoseconds of the first unanswered write
	heard   atomic.Int64 // and of the last read
	in, out atomic.Int64
}

func (w *watch) got(n int) {
	w.waiting.Store(0)
	w.heard.Store(time.Now().UnixNano())
	w.in.Add(int64(n))
}

func (w *watch) sent(n int) {
	w.waiting.CompareAndSwap(0, time.Now().UnixNano())
	w.out.Add(int64(n))
}

// watchedConn is a TCP connection under TLS.
type watchedConn struct {
	*batchConn
	watch *watch
}

func (c *watchedConn) Read(p []byte) (int, error) {
	n, err := c.batchConn.Read(p)
	if n > 0 {
		c.watch.got(n)
	}
	return n, err
}

func (c *watchedConn) Write(p []byte) (int, error) {
	c.watch.sent(len(p))
	return c.batchConn.Write(p)
}

// carrier is one HTTPS connection that carries many streams.
type carrier struct {
	addr    string
	browser string // its family
	watch   *watch
	local   net.Addr
	hangUp  func() error
	way     way
	binding []byte // ties signatures to this connection
	rtt     time.Duration

	down, up run // of all its streams together

	// Guarded by pool.mu.
	streams map[*meter]bool // open now
	big     int             // of them are big transfers
	bulk    bool            // for those, the rest goes through another one if there is one
	freeAt  time.Time       // when the last stream ended
	seen    time.Time       // the last look, by the wall clock
	doubt   chan struct{}   // not nil: gets no streams until it answers a ping; closed when it is clear

	ask chan struct{} // makes look not wait
}

// pool keeps the connections of a client: opens them, finds the frozen ones and
// chooses one for every stream.
type pool struct {
	cfg   ClientConfig
	t     ClientTuning
	event func(Event)

	mu       sync.Mutex
	network  context.Context // ends when the device moves to another one
	leave    context.CancelFunc
	carriers []*carrier
	avoid    map[string]time.Time // frozen address -> until
	browsers []browser            // the first one is in use
	opening  chan struct{}        // an extra connection is being opened, closed at the end
	extras   failures             // of extra connections
	round    *round               // the first connection is being opened
	rounds   failures

	done     [2]Carried   // by closed connections: HTTP/2 and HTTP/3; guarded by mu
	lastOpen atomic.Int64 // nanoseconds the last connection took to open
	quicRTT  atomic.Int64 // nanoseconds, of the last connection by HTTP/3

	wide bool // one TCP connection is not enough for the line; guarded by mu

	compared    *comparison  // the last one on this network; guarded by mu
	fasterUntil atomic.Int64 // unix nanoseconds; big transfers know until then that TCP is much faster here
}

// round is one try to open the first connection, for everybody who needs it: a
// stream each would make a burst of handshakes that no browser makes.
type round struct {
	done  chan struct{}
	start time.Time // these two are known when it is done
	err   error
}

// failures counts what failed in a row.
type failures struct {
	count int
	last  time.Time
}

func (f *failures) add(err error) {
	switch {
	case err == nil:
		*f = failures{}
	case !errors.Is(err, errMoved):
		f.count, f.last = f.count+1, time.Now()
	}
}

// rest is how long to wait before the next try: it doubles from least to most.
func (f *failures) rest(least, most time.Duration) time.Duration {
	if f.count == 0 {
		return 0
	}
	return min(least<<min(f.count-1, 16), most) - time.Since(f.last)
}

// forget removes a connection from the pool; p.mu is held.
func (p *pool) forget(c *carrier) {
	n := len(p.carriers)
	p.carriers = slices.DeleteFunc(p.carriers, func(x *carrier) bool { return x == c })
	if len(p.carriers) < n {
		done := &p.done[kindOf(c)]
		done.In += c.watch.in.Load()
		done.Out += c.watch.out.Load()
	}
	c.settled()
	go c.close() // a frozen one takes its time
}

func (c *carrier) close() { _ = c.hangUp() }

// roundTrip is the shortest one that is known.
func (c *carrier) roundTrip() time.Duration {
	if h, ok := c.way.(*h2Way); ok && h.pace != nil {
		if s, ok := h.pace.line.look(); ok && s.minRTT > 0 {
			return min(c.rtt, s.minRTT)
		}
	}
	return c.rtt
}

func (c *carrier) quic() bool { return strings.HasPrefix(c.addr, quicPrefix) }

// suspect stops giving streams to a connection until it answers; p.mu is held.
func (c *carrier) suspect() {
	if c.doubt == nil {
		c.doubt = make(chan struct{})
		select {
		case c.ask <- struct{}{}:
		default:
		}
	}
}

// settled ends the doubt; p.mu is held.
func (c *carrier) settled() {
	if c.doubt != nil {
		close(c.doubt)
		c.doubt = nil
	}
}

// reset closes everything and forgets the frozen addresses: the device moved to
// another network, where they may work.
func (p *pool) reset() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.leave() // what is being opened belongs to the old network too
	p.network, p.leave = context.WithCancel(context.Background())
	for _, c := range slices.Clone(p.carriers) {
		p.forget(c)
	}
	clear(p.avoid)
	p.extras, p.rounds = failures{}, failures{}
	p.browsers = p.cfg.browsers()
	p.quicRTT.Store(0)
	p.wide = false
	p.compared = nil
	p.fasterUntil.Store(0)
}

// close is a reset after which nothing opens any more.
func (p *pool) close() {
	p.reset()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.leave()
}

func (c *ClientConfig) browsers() []browser {
	all := slices.Concat(c.Browsers, builtinBrowsers)
	var out []browser
	for _, b := range all {
		if c.Browser == BrowserAuto && !slices.ContainsFunc(out, func(x browser) bool { return x.Family == b.Family }) ||
			c.Browser == b.Family && len(out) == 0 {
			out = append(out, b)
		}
	}
	return out
}

func (p *pool) browser() browser {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.browsers[0]
}

// froze moves on to the next browser, unless another connection has done it or
// still works with this one: a server must not see two browsers of one client.
func (p *pool) froze(browser string) {
	if next := p.changeBrowser(browser); next != "" {
		p.event(Event{Kind: BrowserChanged, Browser: next})
	}
}

// changeBrowser returns the new one, if there is any.
func (p *pool) changeBrowser(from string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if slices.ContainsFunc(p.carriers, func(c *carrier) bool { return c.browser == from && c.doubt == nil }) {
		return ""
	}
	if len(p.browsers) < 2 || p.browsers[0].Family != from {
		return ""
	}
	p.browsers = append(p.browsers[1:], p.browsers[0])
	return p.browsers[0].Family
}

// Status is what a client is doing now.
type Status struct {
	Address     string // of a live connection, empty if there is none
	Browser     string // that it looks like
	HTTP3       bool   // one of them speaks HTTP/3
	Connections int
	Streams     int
	In, Out     int64         // bytes on the wire since the client was made
	Took        time.Duration // to open the last connection

	ByHTTP2, ByHTTP3 Carried // the same taken apart: over TCP and over UDP
	QUIC             QUICState
}

// Carried is what one kind of connections does.
type Carried struct {
	Connections int // now
	In, Out     int64
}

// QUICState is how the network treats HTTP/3.
type QUICState string

const (
	QUICUnknown QUICState = ""        // it was not tried, or can not be used with this server
	QUICWorks   QUICState = "works"   // and big transfers go by TCP, because that costs less work
	QUICSlow    QUICState = "slow"    // TCP is much faster there, so big transfers leave as soon as they can
	QUICBlocked QUICState = "blocked" // it does not get through, everything goes by TCP
)

func kindOf(c *carrier) int {
	if c.quic() {
		return 1
	}
	return 0
}

// quicState is called with the lock.
func (p *pool) quicState() QUICState {
	if len(p.cfg.QUIC) == 0 {
		return QUICUnknown
	}
	if p.knowsFaster() {
		return QUICSlow
	}
	if slices.ContainsFunc(p.carriers, (*carrier).quic) {
		return QUICWorks
	}
	for _, a := range p.cfg.QUIC {
		if time.Until(p.avoid[quicPrefix+a]) <= 0 {
			return QUICUnknown
		}
	}
	return QUICBlocked
}

func (p *pool) status() Status {
	p.mu.Lock()
	defer p.mu.Unlock()
	st := Status{Browser: p.browsers[0].Family, Connections: len(p.carriers), Took: time.Duration(p.lastOpen.Load()), QUIC: p.quicState()}
	by := p.done
	for _, c := range p.carriers {
		st.Address, st.Browser = c.addr, c.browser
		st.HTTP3 = st.HTTP3 || c.quic()
		st.Streams += len(c.streams)
		one := &by[kindOf(c)]
		one.Connections++
		one.In += c.watch.in.Load()
		one.Out += c.watch.out.Load()
	}
	st.ByHTTP2, st.ByHTTP3 = by[0], by[1]
	st.In, st.Out = by[0].In+by[1].In, by[0].Out+by[1].Out
	return st
}

func newPool(cfg ClientConfig) *pool {
	p := &pool{cfg: cfg, t: *cfg.Tuning, event: cfg.Event, avoid: map[string]time.Time{}, browsers: cfg.browsers()}
	p.network, p.leave = context.WithCancel(context.Background())
	return p
}

func (p *pool) tlsConfig() *utls.Config {
	c := &utls.Config{ServerName: p.cfg.Name, RootCAs: p.cfg.Roots,
		DynamicRecordSizingDisabled: true} // browsers fill their records from the start
	if p.cfg.Pin != (Pin{}) {
		c.InsecureSkipVerify = true // replaced by the pin
		c.VerifyPeerCertificate = func(certs [][]byte, _ [][]*x509.Certificate) error {
			if len(certs) > 0 {
				if cert, err := x509.ParseCertificate(certs[0]); err == nil && PinOf(cert) == p.cfg.Pin {
					return nil
				}
			}
			return because(ReasonCertificate, errors.New("not the pinned one"))
		}
	}
	return c
}

func (p *pool) open(ctx context.Context, addr string, bulk bool) (*carrier, error) {
	if at, ok := strings.CutPrefix(addr, quicPrefix); ok {
		return p.openQUIC(ctx, at)
	}
	start := time.Now()
	dctx, cancel := context.WithTimeout(ctx, p.t.Connect)
	raw, err := p.cfg.Dial(dctx, "tcp", addr)
	cancel()
	if err != nil {
		return nil, err
	}
	dialed := time.Since(start)
	tune(raw)
	w := &watchedConn{&batchConn{Conn: raw}, &watch{}}
	browser := p.browser()
	c, err := p.handshake(ctx, w, browser)
	if err != nil {
		raw.Close()
		// Silence, a reset or an answer to a broken hello.
		if ctx.Err() == nil && ReasonOf(err) != ReasonCertificate {
			p.froze(browser.Family)
		}
		return nil, err
	}
	c.addr, c.browser, c.watch, c.local, c.bulk = addr, browser.Family, w.watch, raw.LocalAddr(), bulk // nobody else has it yet
	c.rtt = time.Since(start) - dialed                                                                 // each of the two takes one round trip, or longer if a packet is lost
	if dialed > c.rtt/10 {                                                                             // it was a real one
		c.rtt = min(c.rtt, dialed)
	}
	return p.opened(c, start), nil
}

// opened makes a new connection ready for streams.
func (p *pool) opened(c *carrier, start time.Time) *carrier {
	took := time.Since(start)
	p.lastOpen.Store(int64(took))
	p.event(Event{Kind: Connected, Address: c.addr, Browser: c.browser, Took: took})
	c.freeAt, c.seen = time.Now(), wallClock()
	c.streams, c.ask = map[*meter]bool{}, make(chan struct{}, 1)
	return c
}

func (p *pool) handshake(ctx context.Context, w *watchedConn, browser browser) (*carrier, error) {
	u, err := newUClient(w, p.tlsConfig(), browser)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, p.t.Connect)
	defer cancel()
	if err := u.HandshakeContext(ctx); err != nil {
		var wrong *utls.CertificateVerificationError
		if errors.As(err, &wrong) {
			err = because(ReasonCertificate, wrong.Err)
		}
		return nil, fmt.Errorf("TLS: %w", err)
	}
	st := u.ConnectionState()
	if st.Version != tls.VersionTLS13 || st.NegotiatedProtocol != "h2" {
		return nil, errors.New("the server does not speak HTTP/2 over TLS 1.3")
	}
	binding, err := st.ExportKeyingMaterial(bindingLabel, nil, bindingSize)
	if err != nil {
		return nil, err
	}
	h := newH2Conn(u, w.batchConn, true, clientWindows)
	if err := h.write(h.hello()); err != nil {
		return nil, err
	}
	go h.run(nil)
	return &carrier{way: &h2Way{h, browser, p.cfg.Name}, hangUp: h.Close, binding: binding}, nil
}

// addresses returns servers in order of preference, avoided ones last.
func (p *pool) addresses(bulk bool) []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	var out []string
	if !bulk && p.browsers[0].Family == BrowserChrome { // big transfers go by TCP, and only Chrome is known in QUIC
		for _, a := range p.cfg.QUIC {
			out = append(out, quicPrefix+a)
		}
	}
	out = append(out, p.cfg.Addresses...)
	slices.SortStableFunc(out, func(a, b string) int {
		left := func(s string) time.Duration { return max(0, p.avoid[s].Sub(now)) }
		return int(left(a)/time.Millisecond) - int(left(b)/time.Millisecond)
	})
	return out
}

// hurry is how long to wait for those that are being tried. Networks that do not let QUIC
// through are common, and a browser does not give it much time either.
func (p *pool) hurry(running []string) time.Duration {
	if len(running) > 0 && strings.HasPrefix(running[len(running)-1], quicPrefix) {
		return p.t.HurryQUIC
	}
	return p.t.Hurry
}

var errMoved = errors.New("the device moved to another network")

// connect tries the servers in turn and adds the first that works. It does not
// wait long for a slow one before it tries the next. A failure on a network that
// the device has left says nothing about the servers.
func (p *pool) connect(bulk bool) error {
	p.mu.Lock()
	network := p.network
	p.mu.Unlock()
	ctx, cancel := context.WithCancel(network)
	defer cancel()

	type attempt struct {
		addr string
		c    *carrier
		err  error
	}
	left, running, done := p.addresses(bulk), []string{}, make(chan attempt)
	start := func() {
		addr := left[0]
		left, running = left[1:], append(running, addr)
		go func() {
			life := ctx
			if strings.HasPrefix(addr, quicPrefix) {
				life = network // it goes on when TCP is faster
			}
			c, err := p.open(life, addr, bulk)
			select {
			case done <- attempt{addr, c, err}:
			case <-ctx.Done(): // another one was faster or nobody waits
				switch {
				case life == network:
					p.late(network, addr, c, err)
				case err == nil:
					c.close()
				}
			}
		}()
	}
	start()
	var errs []error
	for {
		var hurry <-chan time.Time
		if len(left) > 0 && !p.avoided(left[0]) {
			hurry = time.After(p.hurry(running))
		}
		var a attempt
		select {
		case <-hurry:
			start()
			continue
		case a = <-done:
		case <-network.Done():
			return errMoved
		}
		place := slices.Index(running, a.addr)
		running = slices.Delete(running, place, place+1)
		if a.err == nil {
			p.mu.Lock()
			defer p.mu.Unlock()
			if network.Err() != nil {
				a.c.close()
				return errMoved
			}
			delete(p.avoid, a.addr)
			for _, addr := range running[:place] { // had a head start and lost
				p.avoid[addr] = time.Now().Add(p.t.Penalty)
			}
			if p.enough(bulk) { // the one in doubt has answered meanwhile
				a.c.close()
				return nil
			}
			p.carriers = append(p.carriers, a.c)
			go p.look(a.c)
			return nil
		}
		if network.Err() != nil {
			return errMoved
		}
		p.event(Event{Kind: ConnectFailed, Address: a.addr, Err: a.err})
		p.markBad(a.addr)
		errs = append(errs, fmt.Errorf("%s: %w", a.addr, a.err))
		if len(running) == 0 {
			if len(left) == 0 {
				return noServer(errs)
			}
			start()
		}
	}
}

// late takes a connection of HTTP/3 that has lost the race against TCP. One lost packet is
// enough for that, and on such a line HTTP/3 is worth the most. Browsers do the same.
func (p *pool) late(network context.Context, addr string, c *carrier, err error) {
	if err != nil {
		return // it is avoided already
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if network.Err() != nil || slices.ContainsFunc(p.carriers, (*carrier).quic) {
		go c.close()
		return
	}
	delete(p.avoid, addr)
	for _, other := range p.carriers {
		other.bulk = true // from now on it is for big transfers
	}
	p.carriers = append(p.carriers, c)
	go p.look(c)
}

// noServer explains why no address has worked. A wrong certificate is worth telling
// first: it does not go away by itself.
func noServer(errs []error) error {
	why, all := ReasonServer, errors.Join(errs...)
	if slices.ContainsFunc(errs, func(err error) bool { return ReasonOf(err) == ReasonCertificate }) {
		why = ReasonCertificate
	}
	return because(why, all)
}

// enough tells that the connection that has just been opened is not needed any more;
// p.mu is held.
func (p *pool) enough(bulk bool) bool {
	same, tcp := 0, 0
	for _, c := range p.carriers {
		if c.doubt != nil || !c.way.canOpen() {
			continue
		}
		if c.bulk == bulk {
			same++
		}
		if !c.quic() {
			tcp++
		}
	}
	if bulk && p.wide {
		return tcp >= p.cfg.Connections
	}
	return same > 0
}

func (p *pool) avoided(addr string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return time.Until(p.avoid[addr]) > 0
}

// markBad avoids an address after a failure there. A freeze takes the whole port,
// so its other connections have to prove that they are alive. One that is being
// heard right now does not: then it was not a freeze, which markBad returns.
func (p *pool) markBad(addr string) (frozen bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	frozen = true
	for _, c := range p.carriers {
		switch {
		case c.addr != addr:
		case time.Since(time.Unix(0, c.watch.heard.Load())) < p.t.Silence:
			frozen = false
		default:
			c.suspect()
		}
	}
	penalty := p.t.Penalty
	if !frozen {
		penalty = p.t.Spacing
	}
	p.avoid[addr] = time.Now().Add(penalty)
	return frozen
}

func (p *pool) drop(c *carrier) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.forget(c)
}

// sleepGap is a pause between two looks that means the device slept.
const sleepGap = 5 * time.Second

// wallClock goes on while the device sleeps, the usual one stops.
func wallClock() time.Time { return time.Now().Round(0) }

// slept notices that nobody looked at the connection for a while; p.mu is held.
// Such connections are often dead, and it is quicker to ask than to wait.
func (p *pool) slept(c *carrier) {
	if wallClock().Sub(c.seen) > p.t.Tick+p.t.Silence+p.t.Ping+sleepGap {
		c.watch.waiting.Store(0) // the silence was ours
		c.suspect()
	}
}

// look notices a freeze: we sent something and hear nothing, not even a pong.
func (p *pool) look(c *carrier) {
	tick := time.NewTicker(p.t.Tick)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
		case <-c.ask:
		}
		p.mu.Lock()
		p.slept(c)
		c.seen = wallClock()
		doubt := c.doubt != nil
		listed := slices.Contains(p.carriers, c)
		idle := len(c.streams) == 0 && time.Since(c.freeAt) > p.t.Idle
		p.mu.Unlock()
		if !listed {
			return
		}
		if !idle && c.quic() && time.Since(time.Unix(0, c.watch.heard.Load())) > p.t.KeepQUIC {
			p.mu.Lock()
			open := len(c.streams) > 0
			p.mu.Unlock()
			if open { // the quiet ones need it, and without any a browser lets go too
				go func() {
					ctx, cancel := context.WithTimeout(context.Background(), p.t.Ping)
					defer cancel()
					_ = c.way.ping(ctx)
				}()
			}
		}
		if c.way.over() {
			p.drop(c)
			p.event(c.farewell(Disconnected, c.way.why()))
			return
		}
		if idle {
			p.drop(c)
			p.event(c.farewell(Idle, nil))
			return
		}
		since := c.watch.waiting.Load()
		if !doubt && (since == 0 || time.Since(time.Unix(0, since)) < p.t.Silence) {
			continue
		}
		limit := p.t.Ping
		if doubt { // nobody waits for it, and the network may need a moment after sleep
			limit += p.t.Silence
		}
		before := c.watch.in.Load()
		ctx, cancel := context.WithTimeout(context.Background(), limit)
		err := c.way.ping(ctx)
		cancel()
		p.mu.Lock()
		p.slept(c) // while it waited for the pong
		doubt = c.doubt != nil
		if err == nil || c.watch.in.Load() != before {
			c.settled()
			p.mu.Unlock()
			continue
		}
		p.mu.Unlock()
		p.drop(c)
		switch {
		case !errors.Is(err, context.DeadlineExceeded):
			p.event(c.farewell(Disconnected, err))
		case doubt: // says nothing about the address
			p.event(c.farewell(Unresponsive, nil))
		default:
			p.event(c.farewell(Frozen, nil))
			if p.markBad(c.addr) {
				p.froze(c.browser)
			}
		}
		return
	}
}

// farewell is an event about a connection that is gone.
func (c *carrier) farewell(kind EventKind, err error) Event {
	return Event{Kind: kind, Address: c.addr, Browser: c.browser, In: c.watch.in.Load(), Out: c.watch.out.Load(), Err: err}
}

// take returns a connection for one more stream and opens the first one or an
// extra one when needed.
func (p *pool) take(ctx context.Context, m *meter) (*carrier, error) {
	start, opened := time.Now(), false
	for {
		c, better, left := p.pick(m, time.Since(start))
		if c != nil {
			return c, nil
		}
		var r *round
		var late <-chan time.Time
		var done <-chan struct{}
		if left > 0 {
			late = time.After(left)
		} else {
			r = p.share()
			done = r.done
		}
		select {
		case <-better:
		case <-late:
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-done:
			// A round that was running before this stream came says little about now.
			if r.start.Before(start) {
				continue
			}
			if r.err != nil {
				return nil, r.err
			}
			if opened {
				return nil, because(ReasonServer, errors.New("the connection closes right after it was opened"))
			}
			opened = true
		}
	}
}

// share returns the running round or starts one. It goes on when the stream that
// needed it has left: the next one is never far.
func (p *pool) share() *round {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.round != nil {
		return p.round
	}
	r := &round{done: make(chan struct{})}
	p.round = r
	network, rest := p.network, p.rounds.rest(p.t.Again, p.t.Silence)
	go func() {
		select {
		case <-time.After(rest):
		case <-network.Done():
		}
		r.start = time.Now()
		r.err = p.connect(false)
		p.mu.Lock()
		defer p.mu.Unlock()
		p.rounds.add(r.err)
		p.round = nil
		close(r.done)
	}()
	return r
}

// warm opens a connection in advance.
func (p *pool) warm(ctx context.Context) error {
	m := &meter{}
	c, err := p.take(ctx, m)
	if err == nil {
		p.release(c, m)
	}
	return err
}

// pick returns the connection for a stream. When it is better to wait, it returns a
// channel that tells when to ask again and for how long it is worth waiting. A stream that
// has waited longer takes what there is, or needs a new connection if there is nothing.
func (p *pool) pick(m *meter, waited time.Duration) (*carrier, <-chan struct{}, time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var best, doubted *carrier
	for _, c := range p.carriers {
		if p.slept(c); c.doubt != nil {
			doubted = c
			continue
		}
		if c.quic() && len(c.streams) >= mostInQUIC {
			continue
		}
		if c.way.canOpen() && (best == nil || best.bulk && !c.bulk || best.bulk == c.bulk && c.big < best.big) {
			best = c
		}
	}
	if best == nil {
		if doubted != nil {
			return nil, doubted.doubt, p.t.Doubt - waited
		}
		return nil, nil, 0
	}
	if best.bulk && p.byTCP() < p.cfg.Connections { // it does for now
		p.extra(false)
	}
	best.streams[m] = true
	return best, nil, 0
}

// mostInQUIC is how many streams go into one connection of HTTP/3, which does not tell
// how many a server takes.
const mostInQUIC = 200

// byTCP counts the connections by TCP that can be used; p.mu is held.
func (p *pool) byTCP() int {
	n := 0
	for _, c := range p.carriers {
		if !c.quic() && c.doubt == nil && c.way.canOpen() {
			n++
		}
	}
	return n
}

// wideLine is how much on the way at once is too much for one TCP connection: with the
// usual settings of Linux its buffers end at about 3 MB.
const wideLine = 2 << 20

// place finds a connection for a big transfer and returns it, which may be the one where
// the transfer is already, or nil if nothing better can be had.
//
// Big transfers leave HTTP/3, because it costs more work, for a TCP connection that has
// nothing else in it. Without HTTP/3 it is the other way around: the big one has got the
// connection up to speed, so it stays there and the small ones leave.
func (p *pool) place(from *carrier, m *meter) *carrier {
	if p.cfg.Connections < 2 {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if speed := max(from.down.speed(), from.up.speed()); speed*from.roundTrip().Seconds() > wideLine {
		p.wide = true
	}
	if m.big {
		if c := p.spread(from, m); c != nil {
			return c
		}
		return from
	}
	take := func(c *carrier) *carrier {
		c.streams[m], m.big, m.at = true, true, c
		c.big++
		return c
	}
	if !from.quic() {
		var other *carrier
		for _, c := range p.carriers {
			if c != from && !c.quic() && c.doubt == nil && c.way.canOpen() {
				other = c
			}
		}
		switch {
		case p.wide && other != nil && from.big > other.big, !from.bulk && !p.wide && other != nil && other.big > 0:
			return take(other)
		case !from.bulk:
			from.bulk = true
			if other != nil {
				other.bulk = false
			} else {
				p.extra(false)
			}
			go p.evacuate(from)
		}
		return take(from)
	}
	// Transfers that leave together all wait for the same connection. On a wide line the second of them wants one more.
	for opened := 0; ; opened++ {
		var best *carrier
		tcp := 0
		for _, c := range p.carriers {
			if c.quic() || c.doubt != nil || !c.way.canOpen() {
				continue
			}
			tcp++
			if c.bulk && (best == nil || c.big < best.big) {
				best = c
			}
		}
		if best != nil && (best.big == 0 || !p.wide || tcp >= p.cfg.Connections) {
			return take(best)
		}
		var opening <-chan struct{}
		if opened < p.cfg.Connections {
			opening = p.extra(true)
		}
		if opening == nil {
			if best == nil {
				return nil
			}
			return take(best)
		}
		p.mu.Unlock()
		<-opening
		p.mu.Lock()
	}
}

// stays counts a transfer that has got big in a connection that it can not leave any more.
// If that was for the small ones, they get the other one, as long as nothing big is there.
func (p *pool) stays(c *carrier, m *meter) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if m.big || !c.streams[m] {
		return
	}
	m.big, m.at = true, c
	c.big++
	if c.bulk || c.quic() {
		return
	}
	for _, other := range p.carriers {
		if other != c && !other.quic() && other.bulk && other.big == 0 {
			other.bulk, c.bulk = false, true
			return
		}
	}
}

// spread finds another connection for a big transfer that has company in its own, if the
// line turns out to be too wide for one; p.mu is held. It returns nil if there is none, or
// the transfer has moved already.
func (p *pool) spread(from *carrier, m *meter) *carrier {
	if !p.wide || from.quic() || m.at != from || m.stream == nil || m.stream.mayMove() {
		return nil
	}
	var other *carrier
	tcp := 0
	for _, c := range p.carriers {
		if c.quic() || c.doubt != nil || !c.way.canOpen() {
			continue
		}
		if tcp++; c != from && (other == nil || c.big < other.big) {
			other = c
		}
	}
	switch {
	case other == nil:
		if tcp < p.cfg.Connections {
			p.extra(true)
		}
		return nil
	case from.big < other.big+2:
		return nil
	}
	from.big--
	other.big++
	other.streams[m], m.at = true, other
	return other
}

// mostEvacuated is how many streams leave a connection at once: a page has not many more.
const mostEvacuated = 32

// evacuate moves the small streams of a connection away from a big one.
func (p *pool) evacuate(from *carrier) {
	p.mu.Lock()
	opening := p.opening
	p.mu.Unlock()
	if opening != nil {
		<-opening
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if from.big == 0 {
		return // it is over already
	}
	i := slices.IndexFunc(p.carriers, func(c *carrier) bool { return c != from && !c.bulk && c.doubt == nil && c.way.canOpen() })
	if i < 0 {
		return
	}
	to, n := p.carriers[i], 0
	for m := range from.streams {
		s := m.stream
		if s == nil || m.big || m.grows(p.t) || n >= mostEvacuated {
			continue
		}
		if s.moving.CompareAndSwap(false, true) { // before it gets a place there: it may have one already
			n++
			to.streams[m] = true
			go s.goTo(to)
		}
	}
}

// extra opens one more connection in the background unless that has just been tried and
// returns a channel that is closed at the end. p.mu is held.
func (p *pool) extra(bulk bool) <-chan struct{} {
	if p.opening != nil {
		return p.opening
	}
	if p.extras.rest(p.t.Spacing, p.t.Penalty) > 0 {
		return nil
	}
	done := make(chan struct{})
	p.opening = done
	go func() {
		err := p.connect(bulk)
		p.mu.Lock()
		defer p.mu.Unlock()
		p.extras.add(err)
		p.opening = nil
		close(done)
	}()
	return done
}

// enter makes a stream known, so that it can be asked to leave.
func (p *pool) enter(s *stream) {
	p.mu.Lock()
	defer p.mu.Unlock()
	s.meter.stream = s
	if c := s.carrier; c.bulk && !c.quic() && c.big > 0 { // there was nothing better, but there is or will be
		go p.evacuate(c)
	}
}

func (p *pool) release(c *carrier, m *meter) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if c.streams[m] {
		delete(c.streams, m)
		c.freeAt = time.Now()
		if m.big && c.big > 0 && m.at == c {
			c.big--
			m.big, m.at = false, nil
		}
	}
}
