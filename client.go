package placebo

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"sync"
	"time"
)

// ClientConfig describes a server and how to reach it.
type ClientConfig struct {
	Addresses []string // host:port of the same server, best first
	Name      string   // in TLS
	Key       Key
	Pin       Pin            // the zero value means the usual check of the certificate
	Roots     *x509.CertPool // for the usual check, nil means those of the system

	Browser     string    // a family or BrowserAuto, which is the default
	Browsers    []Browser // newer captures than the built-in ones, the newest first
	Connections int       // at most, 2 by default: a download should not stand in the way of a call

	// Dial is the way to the network, a net.Dialer by default. A program that catches
	// all traffic of a device has to lead these connections past itself.
	Dial func(ctx context.Context, network, address string) (net.Conn, error)

	// Event may be nil. It must return soon and not call the client.
	Event func(Event)

	Tuning *ClientTuning // nil means the defaults
}

// ClientFrom returns the config for a link.
func ClientFrom(l Link) ClientConfig {
	return ClientConfig{Addresses: l.Addresses, Name: l.Name, Key: l.Key, Pin: l.Pin, Browser: l.Browser}
}

// ClientTuning has internal numbers. Any version may change or drop them.
type ClientTuning struct {
	Connect  time.Duration // TCP, and then TLS
	Hurry    time.Duration // the next address is tried without waiting for this one to fail
	Silence  time.Duration // no answer to what we sent: ask with a ping
	Ping     time.Duration // no answer to the ping: the connection is frozen
	Penalty  time.Duration // how long a frozen address is avoided
	Idle     time.Duration // close a connection nobody uses
	Spacing  time.Duration // between extra connections
	Tick     time.Duration // between looks at a connection
	Busy     int           // streams per connection that justify one more
	Pause    time.Duration // a stream silent for longer starts counting anew
	Heavy    int64         // bytes without a pause that make a download
	Patience time.Duration // how long a stream waits for a connection that suits it better
	Doubt    time.Duration // how long it waits for one that has to prove it is alive
	Again    time.Duration // before the servers are tried once more, longer after every failure
}

// DefaultClientTuning returns the numbers used without ClientConfig.Tuning.
func DefaultClientTuning() ClientTuning {
	return ClientTuning{
		Connect: 5 * time.Second, Hurry: 1500 * time.Millisecond, Silence: 3 * time.Second, Ping: 3 * time.Second,
		Penalty: 5*time.Minute + 10*time.Second, // a freeze was measured to last 5 minutes
		Idle:    90 * time.Second, Spacing: 10 * time.Second, Tick: 500 * time.Millisecond, Busy: 8,
		Pause: 2 * time.Second, Heavy: 2 << 20, Patience: 2 * time.Second, Doubt: time.Second,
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
	for _, a := range cfg.Addresses {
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
	cfg.Addresses = slices.Clone(cfg.Addresses)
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
		if _, err := io.Copy(s.out, struct{ io.Reader }{g}); err != nil {
			s.Close()
			return
		}
		_ = s.CloseWrite()
	}()
	_, err = io.Copy(struct{ io.Writer }{app}, s.in)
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
	n, err := io.Copy(io.Discard, s.in)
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
func (c *Client) open(ctx context.Context, r request, app *greeting) (*stream, error) {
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
	in     *frameReader
	out    *frameWriter
	up     *io.PipeWriter
	cancel context.CancelFunc
	local  net.Addr
}

// CloseWrite tells the server that there is nothing more to send.
func (s *stream) CloseWrite() error { return s.up.Close() }

func (s *stream) Close() error {
	s.cancel()
	return s.up.CloseWithError(context.Canceled)
}

func (c *Client) request(ctx context.Context, conn *carrier, m *meter, r request, app *greeting) (*stream, error) {
	// The stream outlives ctx, which covers only the opening.
	sctx, cancel := context.WithCancel(context.Background())
	done := sync.OnceFunc(func() { cancel(); c.pool.release(conn, m) })
	stop := context.AfterFunc(ctx, done)
	pr, pw := io.Pipe()
	req, err := http.NewRequestWithContext(sctx, http.MethodPost, "https://"+c.cfg.Name+"/", pr)
	if err != nil {
		done()
		return nil, err
	}
	cookie, signature := r.seal(c.cfg.Key, conn.binding)
	req.AddCookie(&http.Cookie{Name: cookieName, Value: cookie})
	pause := c.pool.t.Pause
	out := &frameWriter{w: meteredWriter{pw, func(n int) { m.add(n, true, pause) }}}
	answered, early := make(chan struct{}), make(chan bool, 1)
	go func() { early <- app.sendEarly(out, answered) }()
	resp, err := conn.h2.RoundTrip(req)
	close(answered)
	if !stop() && err == nil {
		resp.Body.Close()
		err = ctx.Err()
	}
	if err == nil {
		if err = checkAnswer(resp, c.cfg.Key, conn.binding, signature); err != nil {
			resp.Body.Close()
		}
	}
	if err != nil {
		done()
		pw.CloseWithError(err)
		<-early // the next attempt sends the same
		return nil, err
	}
	if <-early {
		app.first = app.first[app.hello:]
	}
	return &stream{in: &frameReader{r: meteredReader{resp.Body, func(n int) { m.add(n, false, pause) }}},
		out: out, up: pw, cancel: done, local: conn.conn.LocalAddr()}, nil
}
