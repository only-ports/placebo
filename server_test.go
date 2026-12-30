package placebo

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"runtime"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

// another returns one more client of the same server.
func (w *world) another(t *testing.T, key Key) *Client {
	t.Helper()
	cfg := w.cl
	cfg.Key, cfg.Event = key, nil
	c, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// flowing reports whether a download still goes on after a second.
func flowing(c net.Conn) bool {
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	_, err := io.Copy(io.Discard, c)
	return errors.Is(err, context.DeadlineExceeded) || isTimeout(err)
}

func isTimeout(err error) bool {
	var e net.Error
	return errors.As(err, &e) && e.Timeout()
}

func TestRemovedKeyLosesConnection(t *testing.T) {
	w := newWorld(t, nil)
	first, second := Access{Name: "first", Key: NewKey()}, Access{Name: "second", Key: NewKey()}
	if err := w.server.SetAccess([]Access{first, second}); err != nil {
		t.Fatal(err)
	}
	source := endless(t)
	var downloads []net.Conn
	clients := []*Client{w.another(t, first.Key), w.another(t, second.Key)}
	for _, c := range clients {
		d, err := c.DialContext(t.Context(), "tcp", source)
		if err != nil {
			t.Fatal(err)
		}
		defer d.Close()
		if _, err := io.CopyN(io.Discard, d, 1<<20); err != nil {
			t.Fatal(err)
		}
		downloads = append(downloads, d)
	}
	start := time.Now()
	if err := w.server.SetAccess([]Access{second}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, downloads[0]); err == nil || time.Since(start) > time.Second {
		t.Errorf("the removed key went on for %v: %v", time.Since(start), err)
	}
	if !flowing(downloads[1]) {
		t.Error("the other client has noticed")
	}
	if _, err := clients[0].DialContext(t.Context(), "tcp", source); ReasonOf(err) != ReasonKey {
		t.Errorf("a removed key: %v", err)
	}
}

func TestWrongKey(t *testing.T) {
	w := newWorld(t, nil)
	c := w.another(t, NewKey())
	for range 3 {
		conn, err := c.DialContext(t.Context(), "tcp", echoServer(t))
		if ReasonOf(err) != ReasonKey {
			t.Fatalf("%v, %v", conn, err)
		}
	}
	if n := w.paths[0].conns.Load() + w.paths[1].conns.Load(); n != 1 {
		t.Errorf("%d connections, a wrong key is not a broken address", n)
	}
}

func TestWrongCertificate(t *testing.T) {
	for name, change := range map[string]func(*ClientConfig){
		"another pin": func(c *ClientConfig) { c.Pin[0]++ },
		"no pin":      func(c *ClientConfig) { c.Pin = Pin{} }, // self-signed
	} {
		w := newWorld(t, func(_ *ServerConfig, c *ClientConfig, _ *ClientTuning) { c.Browser = BrowserAuto; change(c) })
		if _, err := w.client.DialContext(t.Context(), "tcp", echoServer(t)); ReasonOf(err) != ReasonCertificate {
			t.Errorf("%s: %v", name, err)
		}
		if w.happened(BrowserChanged) {
			t.Errorf("%s: the browser is not to blame", name)
		}
	}
}

func TestAccessEnds(t *testing.T) {
	w := newWorld(t, nil)
	until := time.Now().Add(300 * time.Millisecond)
	a := Access{Name: "guest", Key: NewKey(), Until: until}
	if err := w.server.SetAccess([]Access{a}); err != nil {
		t.Fatal(err)
	}
	c, source := w.another(t, a.Key), endless(t)
	d, err := c.DialContext(t.Context(), "tcp", source)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	time.Sleep(time.Until(until) + 10*time.Millisecond)
	_, err = c.DialContext(t.Context(), "tcp", source)
	var e *Error
	if !errors.As(err, &e) || e.Reason != ReasonEnded || e.Ended.Unix() != until.Unix() {
		t.Errorf("%v", err)
	}
	if !flowing(d) {
		t.Error("an open stream was cut")
	}
	a.Until = time.Time{}
	if err := w.server.SetAccess([]Access{a}); err != nil {
		t.Fatal(err)
	}
	if again, err := c.DialContext(t.Context(), "tcp", source); err != nil {
		t.Errorf("after the date was removed: %v", err)
	} else {
		again.Close()
	}
}

func TestAccessListIsChecked(t *testing.T) {
	w := newWorld(t, nil)
	key := NewKey()
	for name, list := range map[string][]Access{
		"no key":   {{Name: "a"}},
		"same key": {{Name: "a", Key: key}, {Name: "b", Key: key}},
	} {
		if err := w.server.SetAccess(list); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := w.roundTrip(t, echoServer(t), 10); err != nil {
		t.Errorf("a wrong list has changed something: %v", err)
	}
	if err := w.server.SetAccess([]Access{{Name: "a", Key: key}, {Name: "a", Key: NewKey()}}); err != nil {
		t.Errorf("two keys of one name: %v", err)
	}
}

func TestReasons(t *testing.T) {
	w := newWorld(t, func(s *ServerConfig, _ *ClientConfig, _ *ClientTuning) {
		dial := s.Dial
		s.Tuning = new(DefaultServerTuning())
		s.Tuning.Dial = 200 * time.Millisecond
		s.Dial = func(ctx context.Context, access, network, address string) (net.Conn, error) {
			switch address {
			case "secret.test:80":
				return nil, &Error{Reason: ReasonForbidden}
			case "missing.test:80":
				return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
			case "slow.test:80":
				<-ctx.Done()
				return nil, ctx.Err()
			case "far.test:80":
				return nil, errors.New("no route")
			}
			if access != "phone" {
				t.Errorf("dialed for %q", access)
			}
			return dial(ctx, access, network, address)
		}
	})
	dead := listen(t)
	dead.Close()
	for address, want := range map[string]Reason{
		"secret.test:80": ReasonForbidden, "missing.test:80": ReasonNoName, "slow.test:80": ReasonTimeout,
		"far.test:80": ReasonUnreachable, dead.Addr().String(): ReasonRefused,
	} {
		_, err := w.client.DialContext(t.Context(), "tcp", address)
		var op *net.OpError
		if ReasonOf(err) != want || !errors.As(err, &op) || op.Addr.String() != address {
			t.Errorf("%s: %v", address, err)
		}
	}
	if w.paths[1].conns.Load() != 0 {
		t.Error("a dead target was taken for a dead server")
	}
}

func TestFlowLimit(t *testing.T) {
	w := newWorld(t, func(s *ServerConfig, _ *ClientConfig, _ *ClientTuning) {
		s.Tuning = new(DefaultServerTuning())
		s.Tuning.Flows = 2
	})
	target := echoUDP(t, 'a')
	var open []net.Conn
	for range 2 {
		c, err := w.client.DialContext(t.Context(), "udp", target)
		if err != nil {
			t.Fatal(err)
		}
		open = append(open, c)
	}
	if _, err := w.client.DialContext(t.Context(), "udp", target); ReasonOf(err) != ReasonBusy {
		t.Errorf("a flow over the limit: %v", err)
	}
	if err := w.roundTrip(t, echoServer(t), 10); err != nil {
		t.Errorf("TCP is not limited: %v", err)
	}
	for _, c := range open {
		c.Close()
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		c, err := w.client.DialContext(t.Context(), "udp", target)
		if err == nil {
			c.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("closed flows still count: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestServerEvents(t *testing.T) {
	events := make(chan Event, 10)
	w := newWorld(t, func(s *ServerConfig, _ *ClientConfig, _ *ClientTuning) { s.Event = func(e Event) { events <- e } })
	if err := w.roundTrip(t, echoServer(t), 100<<10); err != nil {
		t.Fatal(err)
	}
	w.client.Moved()
	var kinds []EventKind
	for range 2 {
		select {
		case e := <-events:
			kinds = append(kinds, e.Kind)
			if e.Access != "phone" || e.Address == "" || e.Kind == ClientLeft && (e.In < 100<<10 || e.Out < 100<<10) {
				t.Errorf("%+v", e)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("only", kinds)
		}
	}
	if !slices.Equal(kinds, []EventKind{ClientJoined, ClientLeft}) {
		t.Error(kinds)
	}
	w.server.mu.Lock()
	defer w.server.mu.Unlock()
	if n := len(w.server.visitors); n != 0 {
		t.Errorf("%d connections are remembered", n)
	}
}

func TestClosedServer(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	s, err := NewServer(ServerConfig{TLS: &tls.Config{GetCertificate: SelfSigned(key, "site.test")},
		Dial: func(context.Context, string, string, string) (net.Conn, error) { return nil, io.EOF }})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 2)
	for range 2 {
		ln := listen(t)
		go func() { done <- s.Serve(ln) }()
	}
	time.Sleep(50 * time.Millisecond)
	s.Close()
	for range 2 {
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			t.Error(err)
		}
	}
}

// A certificate is renewed long before its end and keeps the pin.
func TestSelfSigned(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pin, err := PinOfKey(key)
	if err != nil {
		t.Fatal(err)
	}
	get := SelfSigned(key, "site.test")
	first, err := get(nil)
	if err != nil || PinOf(first.Leaf) != pin || first.Leaf.VerifyHostname("site.test") != nil {
		t.Fatal(err)
	}
	if same, _ := get(nil); same != first {
		t.Error("made anew without a reason")
	}
	first.Leaf.NotAfter = time.Now().Add(20 * 24 * time.Hour)
	next, err := get(nil)
	if err != nil || next == first || PinOf(next.Leaf) != pin {
		t.Error("not renewed", err)
	}
}

// A connection may wait for its first stream for long, the client asks it meanwhile
// whether it still lives.
func TestPingBeforeFirstStream(t *testing.T) {
	w := newWorld(t, nil)
	if err := w.pool.connect(false); err != nil {
		t.Fatal(err)
	}
	w.pool.mu.Lock()
	c := w.pool.carriers[0]
	w.pool.mu.Unlock()
	for range 3 {
		if err := c.way.ping(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.roundTrip(t, echoServer(t), 1000); err != nil {
		t.Error(err)
	}
	if n := w.paths[0].conns.Load(); n != 1 {
		t.Errorf("%d connections", n)
	}
}

// wrapped takes the first two bytes away, like the header of a proxy behind the server.
type wrapped struct {
	*net.TCPConn
	isPast, tells bool
	direct        *atomic.Int32
}

func (w *wrapped) Read(p []byte) (int, error) {
	if !w.isPast {
		if _, err := io.ReadFull(w.TCPConn, make([]byte, 2)); err != nil {
			return 0, err
		}
		w.isPast = true
	}
	return w.TCPConn.Read(p)
}

func (w *wrapped) Socket() net.Conn {
	if !w.isPast || !w.tells {
		return nil
	}
	w.direct.Add(1)
	return w.TCPConn
}

func TestWrappedTarget(t *testing.T) {
	ln := listen(t)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = c.Write([]byte("no"))
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	for _, tells := range []bool{false, true} {
		var direct atomic.Int32
		w := newWorld(t, func(s *ServerConfig, _ *ClientConfig, _ *ClientTuning) {
			s.Dial = func(ctx context.Context, _, network, address string) (net.Conn, error) {
				c, err := new(net.Dialer).DialContext(ctx, network, address)
				if err != nil {
					return nil, err
				}
				return &wrapped{TCPConn: c.(*net.TCPConn), tells: tells, direct: &direct}, nil
			}
		})
		if err := w.roundTrip(t, ln.Addr().String(), 1<<20); err != nil {
			t.Errorf("tells %v: %v", tells, err)
		}
		if tells != (direct.Load() > 0) && runtime.GOOS != "windows" {
			t.Errorf("tells %v: read directly %d times", tells, direct.Load())
		}
	}
}
