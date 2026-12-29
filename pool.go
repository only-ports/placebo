package placebo

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
)

// callFrom is how many datagrams sent without a pause make a call out of a UDP
// flow: a fraction of a second of sound, but not a question to a time server.
const callFrom = 10

// meter measures the current run of a stream, what it moved without a pause: bytes
// of a TCP connection, datagrams sent by a UDP flow.
type meter struct {
	udp       bool
	run, last atomic.Int64
}

func (m *meter) add(n int, sent bool, pause time.Duration) {
	now := time.Now().UnixNano()
	if now-m.last.Swap(now) > int64(pause) {
		m.run.Store(0)
	}
	switch {
	case !m.udp:
		m.run.Add(int64(n))
	case sent:
		m.run.Add(1)
	}
}

func (m *meter) current(pause time.Duration) int64 {
	if time.Now().UnixNano()-m.last.Load() > int64(pause) {
		return 0
	}
	return m.run.Load()
}

type meteredReader struct {
	io.Reader
	count func(int)
}

func (r meteredReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	r.count(n)
	return n, err
}

type meteredWriter struct {
	io.Writer
	count func(int)
}

func (w meteredWriter) Write(p []byte) (int, error) {
	n, err := w.Writer.Write(p)
	w.count(n)
	return n, err
}

// watchedConn remembers since when the other side owes us an answer.
type watchedConn struct {
	net.Conn
	waiting atomic.Int64 // unix nanoseconds of the first unanswered write
	heard   atomic.Int64 // and of the last read
	in, out atomic.Int64
}

func (c *watchedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.waiting.Store(0)
		c.heard.Store(time.Now().UnixNano())
		c.in.Add(int64(n))
	}
	return n, err
}

func (c *watchedConn) Write(p []byte) (int, error) {
	c.waiting.CompareAndSwap(0, time.Now().UnixNano())
	n, err := c.Conn.Write(p)
	c.out.Add(int64(n))
	return n, err
}

// carrier is one HTTPS connection that carries many streams.
type carrier struct {
	addr    string
	browser string // its family
	conn    *watchedConn
	h2      *http2.ClientConn
	binding []byte // ties signatures to this connection

	// Guarded by pool.mu.
	streams map[*meter]bool // open now
	freeAt  time.Time       // when the last stream ended
	seen    time.Time       // the last look of watch, by the wall clock
	doubt   chan struct{}   // not nil: gets no streams until it answers a ping; closed when it is clear

	ask chan struct{} // makes watch look at once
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
	lastDial time.Time
	opening  chan struct{} // an extra connection is being opened, closed at the end
	extras   failures      // of extra connections
	round    *round        // the first connection is being opened
	rounds   failures

	doneIn, doneOut atomic.Int64 // traffic of closed connections
	lastOpen        atomic.Int64 // nanoseconds the last connection took to open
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
		p.doneIn.Add(c.conn.in.Load())
		p.doneOut.Add(c.conn.out.Load())
	}
	c.settled()
	c.conn.Close()
}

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
	Connections int
	Streams     int
	In, Out     int64         // bytes on the wire since the client was made
	Took        time.Duration // to open the last connection
}

func (p *pool) status() Status {
	p.mu.Lock()
	defer p.mu.Unlock()
	st := Status{Browser: p.browsers[0].Family, Connections: len(p.carriers), In: p.doneIn.Load(), Out: p.doneOut.Load(),
		Took: time.Duration(p.lastOpen.Load())}
	for _, c := range p.carriers {
		st.Address, st.Browser = c.addr, c.browser
		st.Streams += len(c.streams)
		st.In += c.conn.in.Load()
		st.Out += c.conn.out.Load()
	}
	return st
}

func newPool(cfg ClientConfig) *pool {
	p := &pool{cfg: cfg, t: *cfg.Tuning, event: cfg.Event, avoid: map[string]time.Time{}, browsers: cfg.browsers()}
	p.network, p.leave = context.WithCancel(context.Background())
	return p
}

func (p *pool) tlsConfig() *utls.Config {
	c := &utls.Config{ServerName: p.cfg.Name, RootCAs: p.cfg.Roots}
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

func (p *pool) open(ctx context.Context, addr string) (*carrier, error) {
	start := time.Now()
	dctx, cancel := context.WithTimeout(ctx, p.t.Connect)
	raw, err := p.cfg.Dial(dctx, "tcp", addr)
	cancel()
	if err != nil {
		return nil, err
	}
	tune(raw)
	w := &watchedConn{Conn: raw}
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
	took := time.Since(start)
	p.lastOpen.Store(int64(took))
	p.event(Event{Kind: Connected, Address: addr, Browser: browser.Family, Took: took})
	c.addr, c.browser, c.conn = addr, browser.Family, w
	c.freeAt, c.seen = time.Now(), wallClock()
	c.streams, c.ask = map[*meter]bool{}, make(chan struct{}, 1)
	return c, nil
}

func (p *pool) handshake(ctx context.Context, w net.Conn, browser browser) (*carrier, error) {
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
	h2, err := (&http2.Transport{DisableCompression: true}).NewClientConn(u)
	if err != nil {
		return nil, err
	}
	return &carrier{h2: h2, binding: binding}, nil
}

// addresses returns servers in order of preference, avoided ones last.
func (p *pool) addresses() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	out := slices.Clone(p.cfg.Addresses)
	slices.SortStableFunc(out, func(a, b string) int {
		left := func(s string) time.Duration { return max(0, p.avoid[s].Sub(now)) }
		return int(left(a)/time.Millisecond) - int(left(b)/time.Millisecond)
	})
	return out
}

var errMoved = errors.New("the device moved to another network")

// connect tries the servers in turn and adds the first that works. It does not
// wait long for a slow one before it tries the next. A failure on a network that
// the device has left says nothing about the servers.
func (p *pool) connect() error {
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
	left, running, done := p.addresses(), []string{}, make(chan attempt)
	start := func() {
		addr := left[0]
		left, running = left[1:], append(running, addr)
		p.mu.Lock()
		p.lastDial = time.Now()
		p.mu.Unlock()
		go func() {
			c, err := p.open(ctx, addr)
			select {
			case done <- attempt{addr, c, err}:
			case <-ctx.Done(): // another one was faster or nobody waits
				if err == nil {
					c.conn.Close()
				}
			}
		}()
	}
	start()
	var errs []error
	for {
		var hurry <-chan time.Time
		if len(left) > 0 && !p.avoided(left[0]) {
			hurry = time.After(p.t.Hurry)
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
				a.c.conn.Close()
				return errMoved
			}
			delete(p.avoid, a.addr)
			for _, addr := range running[:place] { // had a head start and lost
				p.avoid[addr] = time.Now().Add(p.t.Penalty)
			}
			if p.enough() { // the one in doubt has answered meanwhile
				a.c.conn.Close()
				return nil
			}
			p.carriers = append(p.carriers, a.c)
			go p.watch(a.c)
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

// noServer explains why no address has worked. A wrong certificate is worth telling
// first: it does not go away by itself.
func noServer(errs []error) error {
	why, all := ReasonServer, errors.Join(errs...)
	if slices.ContainsFunc(errs, func(err error) bool { return ReasonOf(err) == ReasonCertificate }) {
		why = ReasonCertificate
	}
	return because(why, all)
}

// enough tells that there are as many good connections as allowed; p.mu is held.
func (p *pool) enough() bool {
	good := 0
	for _, c := range p.carriers {
		if c.doubt == nil && c.h2.CanTakeNewRequest() {
			good++
		}
	}
	return good >= max(1, p.cfg.Connections)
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
		case time.Since(time.Unix(0, c.conn.heard.Load())) < p.t.Silence:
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

// sleepGap is a pause between two looks of watch that means the device slept.
const sleepGap = 5 * time.Second

// wallClock goes on while the device sleeps, the usual one stops.
func wallClock() time.Time { return time.Now().Round(0) }

// slept notices that nobody looked at the connection for a while; p.mu is held.
// Such connections are often dead, and it is quicker to ask than to wait.
func (p *pool) slept(c *carrier) {
	if wallClock().Sub(c.seen) > p.t.Tick+p.t.Silence+p.t.Ping+sleepGap {
		c.conn.waiting.Store(0) // the silence was ours
		c.suspect()
	}
}

// watch notices a freeze: we sent something and hear nothing, not even a pong.
func (p *pool) watch(c *carrier) {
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
		if st := c.h2.State(); st.Closed || st.Closing {
			p.drop(c)
			p.event(c.farewell(Disconnected, nil))
			return
		}
		if idle {
			p.drop(c)
			p.event(c.farewell(Idle, nil))
			return
		}
		since := c.conn.waiting.Load()
		if !doubt && (since == 0 || time.Since(time.Unix(0, since)) < p.t.Silence) {
			continue
		}
		limit := p.t.Ping
		if doubt { // nobody waits for it, and the network may need a moment after sleep
			limit += p.t.Silence
		}
		before := c.conn.in.Load()
		ctx, cancel := context.WithTimeout(context.Background(), limit)
		err := c.h2.Ping(ctx)
		cancel()
		p.mu.Lock()
		p.slept(c) // while it waited for the pong
		doubt = c.doubt != nil
		if err == nil || c.conn.in.Load() != before {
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
	return Event{Kind: kind, Address: c.addr, Browser: c.browser, In: c.conn.in.Load(), Out: c.conn.out.Load(), Err: err}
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
		r.err = p.connect()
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

// How badly a stream fits a connection. A lost packet or a full queue stops all
// streams of a connection, so a call must not share one with a download.
const (
	fits = iota
	slow // next to a download: works, but another connection is better
	bad  // a call next to a download: worth waiting for another connection
)

func (p *pool) fit(c *carrier, m *meter) int {
	call, heavy := false, false
	for s := range c.streams {
		run := s.current(p.t.Pause)
		call = call || s.udp && run >= callFrom
		heavy = heavy || !s.udp && run >= p.t.Heavy
	}
	switch {
	case m.udp && heavy, !m.udp && call: // any TCP stream may become a download
		return bad
	case heavy:
		return slow
	}
	return fits
}

// apart tells how unwelcome a stream is by the kind of the others: UDP flows keep
// together, so that another connection stays free for a download.
func (c *carrier) apart(m *meter) int {
	udp := 0
	for s := range c.streams {
		if s.udp {
			udp++
		}
	}
	switch {
	case !m.udp:
		return udp
	case udp > 0:
		return 0
	}
	return 1 + len(c.streams)
}

// pick returns the best connection for a stream and opens an extra one if that
// helps. When it is better to wait, it returns a channel that tells when to ask
// again and for how long it is worth waiting. A stream that has waited longer takes
// what there is, or needs a new connection if there is nothing.
func (p *pool) pick(m *meter, waited time.Duration) (*carrier, <-chan struct{}, time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var best, doubted *carrier
	var rank [3]int
	for _, c := range p.carriers {
		if p.slept(c); c.doubt != nil {
			doubted = c
			continue
		}
		if !c.h2.CanTakeNewRequest() {
			continue
		}
		if r := [3]int{p.fit(c, m), c.apart(m), len(c.streams)}; best == nil || slices.Compare(r[:], rank[:]) < 0 {
			best, rank = c, r
		}
	}
	if best == nil {
		if doubted != nil {
			return nil, doubted.doubt, p.t.Doubt - waited
		}
		return nil, nil, 0
	}
	fit := rank[0]
	if (fit != fits || len(best.streams) >= p.t.Busy) && len(p.carriers) < p.cfg.Connections && p.opening == nil &&
		// Two streams once put together stay so, a call has no time to lose.
		(fit == bad || time.Since(p.lastDial) > p.t.Spacing) && p.extras.rest(p.t.Spacing, p.t.Penalty) <= 0 {
		p.extra()
	}
	if fit == bad && p.opening != nil && waited < p.t.Patience {
		return nil, p.opening, p.t.Patience - waited
	}
	best.streams[m] = true
	return best, nil, 0
}

// extra opens one more connection in the background; p.mu is held.
func (p *pool) extra() {
	done := make(chan struct{})
	p.opening = done
	go func() {
		err := p.connect()
		p.mu.Lock()
		defer p.mu.Unlock()
		p.extras.add(err)
		p.opening = nil
		close(done)
	}()
}

func (p *pool) release(c *carrier, m *meter) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(c.streams, m)
	c.freeAt = time.Now()
}
