package placebo

import (
	"context"
	"fmt"
	"io"
	"net"
	"slices"
	"sync"
	"testing"
	"time"
)

func TestProxyManyStreams(t *testing.T) {
	w := newWorld(t, nil)
	echo := echoServer(t)
	var wg sync.WaitGroup
	for i := range 60 {
		wg.Go(func() {
			if err := w.roundTrip(t, echo, i*7000); err != nil {
				t.Errorf("stream %d: %v", i, err)
			}
		})
	}
	wg.Wait()
	if n := w.paths[0].conns.Load(); n > int32(w.cl.Connections) || w.paths[1].conns.Load() != 0 {
		t.Errorf("60 streams used %d + %d connections", n, w.paths[1].conns.Load())
	}
}

func TestBigTransfer(t *testing.T) {
	w := newWorld(t, nil)
	if err := w.roundTrip(t, echoServer(t), 32<<20); err != nil {
		t.Fatal(err)
	}
}

// A frozen port must be noticed and left; new streams use the other one.
func TestFreezeSwitchesPath(t *testing.T) {
	w := newWorld(t, nil)
	echo := echoServer(t)
	if err := w.roundTrip(t, echo, 1000); err != nil {
		t.Fatal(err)
	}
	old, err := w.client.DialContext(t.Context(), "tcp", echo)
	if err != nil {
		t.Fatal(err)
	}
	w.paths[0].frozen.Store(true)
	start := time.Now()
	if err := w.roundTrip(t, echo, 1000); err != nil {
		t.Fatalf("the stream opened during a freeze was lost: %v", err)
	}
	t.Logf("switched in %v", time.Since(start))
	if w.paths[1].conns.Load() == 0 {
		t.Error("the second path was not used")
	}
	// The connection that was open breaks at once instead of hanging.
	if _, err := io.ReadAll(old); err == nil {
		t.Error("a broken connection looks finished")
	}
	n := w.paths[0].conns.Load()
	if err := w.roundTrip(t, echo, 1000); err != nil || w.paths[0].conns.Load() != n {
		t.Errorf("the frozen port was tried again: %v", err)
	}
}

func TestFreezeSwitchesBrowser(t *testing.T) {
	w := newWorld(t, func(_ *ServerConfig, c *ClientConfig, _ *ClientTuning) { c.Browser = BrowserAuto })
	echo := echoServer(t)
	if err := w.roundTrip(t, echo, 1000); err != nil || w.pool.status().Browser != builtinBrowsers[0].Family {
		t.Fatal(err, w.pool.status().Browser)
	}
	w.paths[0].frozen.Store(true)
	if err := w.roundTrip(t, echo, 1000); err != nil || w.pool.status().Browser != builtinBrowsers[1].Family {
		t.Fatal(err, w.pool.status().Browser)
	}
	w.client.Moved() // another network
	if b := w.pool.status().Browser; b != builtinBrowsers[0].Family {
		t.Error(b)
	}
}

// Slow targets and quiet connections must not look like a freeze.
func TestQuietIsNotFrozen(t *testing.T) {
	w := newWorld(t, nil)
	c := w.connect(t, echoServer(t))
	if _, err := c.Write([]byte("slow")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	_ = c.CloseWrite()
	if got, err := io.ReadAll(c); err != nil || string(got) != "slow" {
		t.Fatalf("%q %v", got, err)
	}
	if w.paths[1].conns.Load() != 0 {
		t.Error("switched without a reason")
	}
}

func TestIdleConnectionCloses(t *testing.T) {
	w := newWorld(t, func(_ *ServerConfig, _ *ClientConfig, tm *ClientTuning) { tm.Idle = 100 * time.Millisecond })
	echo := echoServer(t)
	for range 2 {
		if err := w.roundTrip(t, echo, 10); err != nil {
			t.Fatal(err)
		}
		time.Sleep(400 * time.Millisecond)
		w.pool.mu.Lock()
		n := len(w.pool.carriers)
		w.pool.mu.Unlock()
		if n != 0 {
			t.Fatalf("%d connections left", n)
		}
	}
}

func TestBrokenTargetIsNotACleanEnd(t *testing.T) {
	w := newWorld(t, nil)
	ln := listen(t)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		_, _ = c.Write([]byte("partial"))
		time.Sleep(100 * time.Millisecond)
		_ = c.(*net.TCPConn).SetLinger(0)
		c.Close()
	}()
	c := w.connect(t, ln.Addr().String())
	if got, err := io.ReadAll(c); err == nil {
		t.Errorf("a reset looks like a clean end after %q", got)
	}
}

// silentServer takes connections and says nothing.
func silentServer(t *testing.T) string {
	ln := listen(t)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { c.Close() })
		}
	}()
	return ln.Addr().String()
}

func (p *pool) alive() []*carrier {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.carriers)
}

// An extra connection that does not open must not take the working one along.
func TestFailedExtraKeepsDownload(t *testing.T) {
	w := newWorld(t, nil)
	w.pool.cfg.Addresses = w.pool.cfg.Addresses[:1]
	w.download(t, endless(t))
	working := w.pool.alive()[0]
	w.paths[0].shut.Store(true)
	w.talk(t, echoUDP(t, 'a'))
	before := working.conn.in.Load()
	time.Sleep(300 * time.Millisecond)
	if working.conn.in.Load()-before < 1<<20 {
		t.Error("the download was cut")
	}
	if w.paths[0].conns.Load() < 2 {
		t.Error("no extra connection was tried")
	}
	if left := time.Until(w.pool.avoid[w.pool.cfg.Addresses[0]]); left > time.Second {
		t.Error("a port that works is avoided for", left)
	}
}

// A dead connection must not take along the healthy one on the same address.
func TestOneDeadConnection(t *testing.T) {
	w := newWorld(t, nil)
	d := w.download(t, endless(t))
	dead := &carrier{addr: w.cl.Addresses[0], browser: w.pool.browser().Family}
	healthy := w.pool.alive()[0]
	if w.pool.markBad(dead.addr) {
		t.Error("a port that is being heard counts as frozen")
	}
	if got := w.pool.alive(); len(got) != 1 || got[0] != healthy {
		t.Error("the healthy connection was closed")
	}
	d.Close()
}

// A quiet connection to an address that failed stays if it answers.
func TestDoubtEndsWithPong(t *testing.T) {
	w := newWorld(t, nil)
	echo := echoServer(t)
	if err := w.roundTrip(t, echo, 10); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	w.pool.markBad(w.cl.Addresses[0])
	start := time.Now()
	if err := w.roundTrip(t, echo, 10); err != nil || w.pool.status().Connections != 1 || w.paths[1].conns.Load() != 0 {
		t.Errorf("%v, %+v", err, w.pool.status())
	}
	if took := time.Since(start); took > 150*time.Millisecond {
		t.Errorf("waited %v for a connection that was alive", took)
	}
}

// What was being opened on the old network must not harm the new one.
func TestOldDialAfterMove(t *testing.T) {
	w := newWorld(t, func(_ *ServerConfig, c *ClientConfig, _ *ClientTuning) { c.Browser = BrowserAuto })
	good := w.pool.cfg.Addresses
	w.pool.cfg.Addresses = []string{silentServer(t)}
	opened := make(chan error, 1)
	go func() {
		s, err := w.dial(t.Context(), echoServer(t))
		if err == nil {
			s.Close()
		}
		opened <- err
	}()
	time.Sleep(100 * time.Millisecond)
	w.pool.mu.Lock()
	w.pool.cfg.Addresses = good
	w.pool.mu.Unlock()
	start := time.Now()
	w.pool.reset()
	if err := <-opened; err != nil || time.Since(start) > 500*time.Millisecond {
		t.Errorf("the stream waited %v for the old network: %v", time.Since(start), err)
	}
	time.Sleep(1200 * time.Millisecond) // the old dial would have failed by now
	if st := w.pool.status(); st.Connections != 1 || st.Browser != builtinBrowsers[0].Family || len(w.pool.avoid) != 0 {
		t.Errorf("%+v, avoided %v", st, w.pool.avoid)
	}
}

// After sleep all the dead connections are noticed at once.
func TestSleep(t *testing.T) {
	w := newWorld(t, func(_ *ServerConfig, _ *ClientConfig, tm *ClientTuning) {
		tm.Silence, tm.Ping = time.Second, time.Second
	})
	echo := echoServer(t)
	for range 2 {
		if err := w.pool.connect(); err != nil {
			t.Fatal(err)
		}
	}
	w.paths[0].frozen.Store(true)
	w.pool.mu.Lock()
	for _, c := range w.pool.carriers {
		c.seen = c.seen.Add(-time.Hour)
	}
	w.pool.mu.Unlock()
	fresh := newRelay(t, w.paths[0].to)
	w.pool.mu.Lock()
	w.pool.cfg.Addresses = []string{fresh.ln.Addr().String()}
	w.pool.mu.Unlock()
	start := time.Now()
	if err := w.roundTrip(t, echo, 10); err != nil || time.Since(start) > 700*time.Millisecond {
		t.Errorf("the first page after sleep took %v: %v", time.Since(start), err)
	}
	time.Sleep(2200 * time.Millisecond)
	if n := len(w.pool.alive()); n != 1 {
		t.Errorf("%d connections, the dead ones must be gone", n)
	}
	if len(w.pool.avoid) != 0 {
		t.Error("sleep was taken for a freeze")
	}
}

func TestBrokenHelloChangesBrowser(t *testing.T) {
	w := newWorld(t, func(_ *ServerConfig, c *ClientConfig, _ *ClientTuning) { c.Browser = BrowserAuto })
	ln := listen(t)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Read(make([]byte, 1000))
			_, _ = c.Write([]byte{21, 3, 3, 0, 2, 2, 40}) // alert: handshake failure
			c.Close()
		}
	}()
	w.pool.cfg.Addresses = []string{ln.Addr().String()}
	_ = w.pool.connect()
	if got := w.pool.browser().Family; got != builtinBrowsers[1].Family {
		t.Error("stuck with", got)
	}
}

func TestCallStaysTogether(t *testing.T) {
	w := newWorld(t, nil)
	for range 2 {
		if err := w.pool.connect(); err != nil {
			t.Fatal(err)
		}
	}
	echo := echoUDP(t, 'a')
	w.talk(t, echo)
	w.talk(t, echo)
	if got := w.pool.kinds(); !slices.Equal(got, []string{"", "uu"}) {
		t.Errorf("%q", got)
	}
	w.download(t, endless(t))
	if got := w.pool.kinds(); !slices.Equal(got, []string{"D", "uu"}) {
		t.Errorf("%q", got)
	}
}

// Spacing is for spare connections, not for a call that would share with a download.
func TestCallDoesNotWaitForSpacing(t *testing.T) {
	w := newWorld(t, func(_ *ServerConfig, _ *ClientConfig, tm *ClientTuning) { tm.Spacing = time.Minute })
	w.download(t, endless(t))
	w.talk(t, echoUDP(t, 'a'))
	if got := w.pool.kinds(); !slices.Equal(got, []string{"D", "u"}) {
		t.Errorf("%q", got)
	}
}

func silentUDP(t *testing.T) string {
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c.LocalAddr().String()
}

// Many streams at once share the handshakes, and each waits no longer than it wants.
func TestStreamsShareDialing(t *testing.T) {
	w := newWorld(t, nil)
	for _, r := range w.paths {
		r.shut.Store(true)
	}
	var wg sync.WaitGroup
	for range 40 {
		wg.Go(func() {
			if s, err := w.dial(t.Context(), "203.0.113.1:80"); err == nil {
				s.Close()
				t.Error("opened through a dead server")
			}
		})
	}
	wg.Wait()
	if n := w.paths[0].conns.Load() + w.paths[1].conns.Load(); n > 6 {
		t.Errorf("%d connections for one burst of streams", n)
	}

	w.pool.cfg.Addresses = []string{silentServer(t)}
	start := time.Now()
	for range 3 {
		wg.Go(func() {
			ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
			defer cancel()
			_, _ = w.dial(ctx, "203.0.113.1:80")
		})
	}
	wg.Wait()
	if took := time.Since(start); took > 500*time.Millisecond {
		t.Errorf("a stream with 300 ms to spare waited %v", took)
	}
}

// The pause between tries grows while the servers do not answer.
func TestDialingSlowsDown(t *testing.T) {
	w := newWorld(t, func(_ *ServerConfig, _ *ClientConfig, tm *ClientTuning) { tm.Silence = time.Second })
	for _, r := range w.paths {
		r.shut.Store(true)
	}
	for start := time.Now(); time.Since(start) < 1500*time.Millisecond; {
		_, _ = w.dial(t.Context(), "203.0.113.1:80")
	}
	if n := w.paths[0].conns.Load(); n < 3 || n > 9 { // pauses of 20, 40, 80 ... ms
		t.Errorf("%d tries in a second and a half", n)
	}
	for _, r := range w.paths {
		r.shut.Store(false)
	}
	if err := w.roundTrip(t, echoServer(t), 10); err != nil {
		t.Error(err)
	}
}

// A slow answer after sleep must not add a connection every time.
func TestSlowPongAfterSleep(t *testing.T) {
	w := newWorld(t, func(_ *ServerConfig, _ *ClientConfig, tm *ClientTuning) {
		tm.Silence, tm.Ping = time.Second, time.Second
	})
	echo := echoServer(t)
	if err := w.roundTrip(t, echo, 10); err != nil {
		t.Fatal(err)
	}
	for _, r := range w.paths {
		r.lag.Store(300) // longer than the doubt of 200 ms
	}
	for range 4 {
		w.pool.mu.Lock()
		for _, c := range w.pool.carriers {
			c.seen = c.seen.Add(-time.Hour)
		}
		w.pool.mu.Unlock()
		if err := w.roundTrip(t, echo, 10); err != nil {
			t.Error(err)
		}
	}
	if n := w.pool.status().Connections; n > w.cl.Connections {
		t.Errorf("%d connections of %d", n, w.cl.Connections)
	}
}

// Only an address that had a head start has lost the race.
func TestLateAddressIsNotBlamed(t *testing.T) {
	w := newWorld(t, func(_ *ServerConfig, _ *ClientConfig, tm *ClientTuning) { tm.Hurry = 100 * time.Millisecond })
	w.paths[0].lag.Store(250)
	w.paths[1].lag.Store(900)
	if err := w.pool.connect(); err != nil {
		t.Fatal(err)
	}
	if c := w.pool.alive()[0]; c.addr != w.cl.Addresses[0] || w.paths[1].conns.Load() == 0 {
		t.Fatalf("not the case under test: %s, %d", c.addr, w.paths[1].conns.Load())
	}
	if w.pool.avoided(w.cl.Addresses[1]) {
		t.Error("the spare address is avoided because it started later")
	}
}

// A failed extra connection changes nothing while the first one works, and the
// tries become rare.
func TestExtraFailures(t *testing.T) {
	w := newWorld(t, func(_ *ServerConfig, c *ClientConfig, tm *ClientTuning) {
		c.Browser = BrowserAuto
		tm.Spacing, tm.Busy = 50*time.Millisecond, 1
	})
	if err := w.pool.connect(); err != nil {
		t.Fatal(err)
	}
	for _, r := range w.paths {
		r.shut.Store(true)
	}
	echo := echoServer(t)
	hold, err := w.dial(t.Context(), echo)
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Close()
	for start := time.Now(); time.Since(start) < 1600*time.Millisecond; time.Sleep(10 * time.Millisecond) {
		s, err := w.dial(t.Context(), echo)
		if err != nil {
			t.Fatal(err)
		}
		s.Close()
	}
	if n := w.paths[1].conns.Load(); n < 2 || n > 6 { // 50, 100, 200 ... ms instead of 30 tries
		t.Errorf("%d tries of an extra connection", n)
	}
	if w.happened(BrowserChanged) {
		t.Error("the browser changed next to a working connection")
	}
}

func TestClosedPoolStaysClosed(t *testing.T) {
	w := newWorld(t, nil)
	if err := w.roundTrip(t, echoServer(t), 10); err != nil {
		t.Fatal(err)
	}
	w.pool.close()
	before := w.paths[0].conns.Load()
	start := time.Now()
	if s, err := w.dial(t.Context(), echoServer(t)); err == nil {
		s.Close()
		t.Error("a closed pool opened a stream")
	}
	if time.Since(start) > time.Second || w.paths[0].conns.Load() != before || w.pool.status().Connections != 0 {
		t.Errorf("%v, %+v", time.Since(start), w.pool.status())
	}
}

// endless sends bytes until it is closed.
func endless(t *testing.T) string {
	ln := listen(t)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				for {
					if _, err := c.Write(make([]byte, 32<<10)); err != nil {
						return
					}
				}
			}()
		}
	}()
	return ln.Addr().String()
}

// download reads until it is stopped and returns once it counts as one.
func (w *world) download(t *testing.T, target string) *stream {
	t.Helper()
	s, err := w.dial(t.Context(), target)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	started := make(chan struct{})
	go func() {
		_, _ = io.CopyN(io.Discard, s.in, 4<<20)
		close(started)
		_, _ = io.Copy(io.Discard, s.in)
	}()
	<-started
	return s
}

func (w *world) talk(t *testing.T, echo string) {
	t.Helper()
	s, err := w.client.DialContext(t.Context(), "udp", echo)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	go func() { _, _ = io.Copy(io.Discard, s) }()
	go func() {
		for {
			if _, err := s.Write(make([]byte, 1000)); err != nil {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
}

// kinds lists what each connection carries.
func (p *pool) kinds() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []string
	for _, c := range p.carriers {
		kind := ""
		for m := range c.streams {
			switch run := m.current(p.t.Pause); {
			case m.udp:
				kind += "u"
			case run >= p.t.Heavy:
				kind += "D"
			default:
				kind += "t"
			}
		}
		out = append(out, string(slices.Sorted(slices.Values([]byte(kind)))))
	}
	slices.Sort(out)
	return out
}

func TestCallsAndDownloadsApart(t *testing.T) {
	t.Run("a call during a download", func(t *testing.T) {
		w := newWorld(t, nil)
		w.download(t, endless(t))
		w.talk(t, echoUDP(t, 'a'))
		w.talk(t, echoUDP(t, 'a'))
		if got := w.pool.kinds(); !slices.Equal(got, []string{"D", "uu"}) {
			t.Errorf("%q", got)
		}
	})
	t.Run("a download during a call", func(t *testing.T) {
		w := newWorld(t, nil)
		w.talk(t, echoUDP(t, 'a'))
		time.Sleep(200 * time.Millisecond) // it takes some sound to be a call
		w.download(t, endless(t))
		w.download(t, endless(t))
		if got := w.pool.kinds(); !slices.Equal(got, []string{"DD", "u"}) {
			t.Errorf("%q", got)
		}
	})
	t.Run("pages during a download", func(t *testing.T) {
		w := newWorld(t, nil)
		d := w.download(t, endless(t))
		echo := echoServer(t)
		if err := w.roundTrip(t, echo, 10); err != nil {
			t.Fatal(err)
		}
		for i := 0; len(w.pool.kinds()) < 2; i++ {
			if i == 100 {
				t.Fatal("no second connection")
			}
			time.Sleep(10 * time.Millisecond)
		}
		quiet := func() string {
			s, err := w.dial(t.Context(), echo)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			return fmt.Sprint(w.pool.kinds())
		}
		if got := quiet(); got != "[D t]" {
			t.Error(got)
		}
		// Once the download is over, one connection is enough for new streams.
		d.Close()
		time.Sleep(50 * time.Millisecond)
		if got := quiet(); got != "[ t]" {
			t.Error(got)
		}
	})
	t.Run("no more connections than allowed", func(t *testing.T) {
		w := newWorld(t, func(_ *ServerConfig, c *ClientConfig, _ *ClientTuning) { c.Connections = 1 })
		w.download(t, endless(t))
		start := time.Now()
		w.talk(t, echoUDP(t, 'a'))
		if got := w.pool.kinds(); !slices.Equal(got, []string{"Du"}) || time.Since(start) > 500*time.Millisecond {
			t.Errorf("%q after %v", got, time.Since(start))
		}
	})
}
