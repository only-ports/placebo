package placebo

import (
	"context"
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

// A connection for big transfers that does not open must not take the working one along.
func TestFailedExtraKeepsDownload(t *testing.T) {
	w := newWorld(t, nil)
	w.pool.cfg.Addresses = w.pool.cfg.Addresses[:1]
	if err := w.roundTrip(t, echoServer(t), 10); err != nil {
		t.Fatal(err)
	}
	working := w.pool.alive()[0]
	w.paths[0].shut.Store(true)
	w.download(t, endless(t))
	w.wait(t, "another try", func() bool { return w.paths[0].conns.Load() >= 2 })
	time.Sleep(100 * time.Millisecond)
	before := working.watch.in.Load()
	time.Sleep(300 * time.Millisecond)
	if working.watch.in.Load()-before < 1<<20 {
		t.Error("the download was cut")
	}
	w.pool.mu.Lock()
	defer w.pool.mu.Unlock()
	if left := time.Until(w.pool.avoid[w.pool.cfg.Addresses[0]]); left > time.Second {
		t.Error("a port that works is avoided for", left)
	}
}

// A dead connection must not take along the healthy ones on the same address.
func TestOneDeadConnection(t *testing.T) {
	w := newWorld(t, nil)
	w.download(t, endless(t))
	time.Sleep(50 * time.Millisecond)
	if w.pool.markBad(w.cl.Addresses[0]) {
		t.Error("a port that is being heard counts as frozen")
	}
	time.Sleep(500 * time.Millisecond) // the quiet one has answered meanwhile
	if got := w.pool.alive(); len(got) != 2 {
		t.Errorf("%d connections of 2 are left", len(got))
	}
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
	for _, bulk := range []bool{false, true} {
		if err := w.pool.connect(bulk); err != nil {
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
	_ = w.pool.connect(false)
	if got := w.pool.browser().Family; got != builtinBrowsers[1].Family {
		t.Error("stuck with", got)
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
	if err := w.pool.connect(false); err != nil {
		t.Fatal(err)
	}
	if c := w.pool.alive()[0]; c.addr != w.cl.Addresses[0] || w.paths[1].conns.Load() == 0 {
		t.Fatalf("not the case under test: %s, %d", c.addr, w.paths[1].conns.Load())
	}
	if w.pool.avoided(w.cl.Addresses[1]) {
		t.Error("the spare address is avoided because it started later")
	}
}

// When the connection for big transfers does not open, they stay where they are, and the
// tries become rare.
func TestExtraFailures(t *testing.T) {
	w := newWorld(t, func(_ *ServerConfig, c *ClientConfig, tm *ClientTuning) {
		c.Browser = BrowserAuto
		tm.Spacing, tm.Heavy = 50*time.Millisecond, 1
	})
	if err := w.pool.connect(false); err != nil {
		t.Fatal(err)
	}
	for _, r := range w.paths {
		r.shut.Store(true)
	}
	echo := echoServer(t)
	for start := time.Now(); time.Since(start) < 1600*time.Millisecond; time.Sleep(10 * time.Millisecond) {
		if err := w.roundTrip(t, echo, 1000); err != nil {
			t.Fatal(err)
		}
	}
	if n := w.paths[1].conns.Load(); n < 2 || n > 6 { // 50, 100, 200 ... ms instead of 100 tries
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

// download reads until it is stopped and returns once it has a connection to itself.
func (w *world) download(t *testing.T, target string) *stream {
	t.Helper()
	s, err := w.dial(t.Context(), target)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	go func() { _, _ = s.in.WriteTo(io.Discard) }()
	w.wait(t, "the transfer to be noticed", func() bool {
		w.pool.mu.Lock()
		defer w.pool.mu.Unlock()
		return s.meter.big || w.cl.Connections < 2 || w.paths[0].shut.Load()
	})
	return s
}

func (w *world) wait(t *testing.T, what string, ready func() bool) {
	t.Helper()
	for start := time.Now(); !ready(); time.Sleep(5 * time.Millisecond) {
		if time.Since(start) > 5*time.Second {
			t.Fatal("waited too long for", what)
		}
	}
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

// kinds lists what each connection carries, the one for big transfers with a star.
func (p *pool) kinds() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []string
	for _, c := range p.carriers {
		kind := ""
		for m := range c.streams {
			switch {
			case m.udp:
				kind += "u"
			case m.big:
				kind += "B"
			default:
				kind += "t"
			}
		}
		if kind = string(slices.Sorted(slices.Values([]byte(kind)))); c.bulk {
			kind = "*" + kind
		}
		out = append(out, kind)
	}
	slices.Sort(out)
	return out
}

// settles waits until the connections carry what they should.
func (w *world) settles(t *testing.T, want ...string) {
	t.Helper()
	for start := time.Now(); !slices.Equal(w.pool.kinds(), want); time.Sleep(5 * time.Millisecond) {
		if time.Since(start) > 3*time.Second {
			t.Fatalf("%q instead of %q", w.pool.kinds(), want)
		}
	}
}

func TestBigTransfersMove(t *testing.T) {
	t.Run("others leave", func(t *testing.T) {
		w := newWorld(t, nil)
		w.talk(t, echoUDP(t, 'a'))
		if s, err := w.dial(t.Context(), silentServer(t)); err != nil {
			t.Fatal(err)
		} else {
			t.Cleanup(func() { s.Close() })
			go func() { _, _ = s.in.WriteTo(io.Discard) }() // or it does not notice that it has moved
		}
		w.settles(t, "tu")
		w.download(t, endless(t))
		w.settles(t, "*B", "tu")
		w.talk(t, echoUDP(t, 'a'))
		w.settles(t, "*B", "tuu")
	})
	t.Run("a second one goes to the first", func(t *testing.T) {
		w := newWorld(t, nil)
		w.download(t, endless(t))
		w.settles(t, "", "*B")
		w.pool.mu.Lock()
		w.pool.wide = false // which is hard to tell without a line
		w.pool.mu.Unlock()
		w.talk(t, echoUDP(t, 'a'))
		w.settles(t, "*B", "u")
	})
	t.Run("a wide line takes two", func(t *testing.T) {
		w := newWorld(t, nil)
		w.download(t, endless(t))
		w.settles(t, "", "*B")
		w.pool.mu.Lock()
		w.pool.wide = true
		w.pool.mu.Unlock()
		w.download(t, endless(t))
		w.settles(t, "*B", "B")
	})
	t.Run("and those that are there already", func(t *testing.T) {
		w := newWorld(t, func(_ *ServerConfig, _ *ClientConfig, tm *ClientTuning) {
			tm.Heavy, tm.Ping = 100<<10, 5*time.Second // the answer has to pass the downloads
		})
		w.pool.wide = false
		w.download(t, endless(t))
		w.settles(t, "", "*B")
		for range 2 { // they begin in the other one and come here
			w.download(t, endless(t))
		}
		w.settles(t, "", "*BBB")
		w.pool.mu.Lock()
		w.pool.wide = true // it turns out only now
		w.pool.mu.Unlock()
		w.settles(t, "*BB", "B") // the others have moved to the first one, that works once
	})
	t.Run("not when only one connection is allowed", func(t *testing.T) {
		w := newWorld(t, func(_ *ServerConfig, c *ClientConfig, _ *ClientTuning) { c.Connections = 1 })
		w.download(t, endless(t))
		time.Sleep(300 * time.Millisecond)
		if got := w.pool.kinds(); !slices.Equal(got, []string{"t"}) {
			t.Errorf("%q", got)
		}
	})
	t.Run("without losing a byte", func(t *testing.T) {
		w := newWorld(t, func(_ *ServerConfig, _ *ClientConfig, tm *ClientTuning) { tm.Heavy = 100 << 10 })
		w.pool.wide = true
		echo := echoServer(t)
		var all sync.WaitGroup
		for i := range 20 {
			all.Go(func() {
				if err := w.roundTrip(t, echo, 3<<20+i); err != nil {
					t.Error(err)
				}
			})
		}
		all.Wait()
		if n := w.paths[0].conns.Load(); n != 2 {
			t.Errorf("%d connections", n)
		}
	})
	t.Run("and live on without the other connection", func(t *testing.T) {
		w := newWorld(t, nil)
		s := w.download(t, endless(t))
		w.settles(t, "", "*B")
		w.pool.mu.Lock()
		var first *carrier
		for _, c := range w.pool.carriers {
			if !c.bulk {
				first = c
			}
		}
		w.pool.mu.Unlock()
		time.Sleep(200 * time.Millisecond)
		w.pool.drop(first)
		before := s.meter.down.last.Load()
		time.Sleep(200 * time.Millisecond)
		if s.meter.down.last.Load() == before {
			t.Error("the download ended")
		}
		if err := w.roundTrip(t, echoServer(t), 10); err != nil {
			t.Error(err)
		}
	})
}

// A call that begins just when the others leave a big transfer must not stay with it.
func TestLateStreamsLeaveToo(t *testing.T) {
	w := newWorld(t, nil)
	w.download(t, endless(t))
	w.settles(t, "", "*B")
	w.pool.mu.Lock()
	var other *carrier
	for _, c := range w.pool.carriers {
		if !c.bulk {
			other = c
		}
	}
	other.suspect() // nobody gets it for a moment
	w.pool.mu.Unlock()
	time.AfterFunc(30*time.Millisecond, func() {
		w.pool.mu.Lock()
		defer w.pool.mu.Unlock()
		other.settled()
	})
	for range 5 {
		w.talk(t, echoUDP(t, 'a'))
	}
	w.wait(t, "the calls to leave", func() bool { return slices.Contains(w.pool.kinds(), "*B") })
}

// A stream that was small when it left a big transfer may get big itself. It can not move
// again, but the pool has to know what it is.
func TestSmallStreamGetsBigLater(t *testing.T) {
	w := newWorld(t, nil)
	first := w.download(t, endless(t))
	w.settles(t, "", "*B")
	ln, more := listen(t), make(chan struct{})
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = c.Write(make([]byte, 1000))
		<-more
		for {
			if _, err := c.Write(make([]byte, 32<<10)); err != nil {
				return
			}
		}
	}()
	w.pool.mu.Lock()
	var other *carrier
	for _, c := range w.pool.carriers {
		if !c.bulk {
			other = c
		}
	}
	other.suspect() // so the next one begins next to the big transfer
	w.pool.mu.Unlock()
	s, err := w.dial(t.Context(), ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	go func() { _, _ = s.in.WriteTo(io.Discard) }()
	w.pool.mu.Lock()
	other.settled()
	w.pool.mu.Unlock()
	go w.pool.evacuate(s.carrier)
	w.wait(t, "it to leave", s.moved.Load)
	close(more)
	w.wait(t, "it to count", func() bool {
		w.pool.mu.Lock()
		defer w.pool.mu.Unlock()
		return s.meter.big && s.meter.at == other && other.big == 1 && other.streams[s.meter]
	})
	first.Close()
	s.Close()
	w.wait(t, "nothing to be left", func() bool {
		w.pool.mu.Lock()
		defer w.pool.mu.Unlock()
		for _, c := range w.pool.carriers {
			if c.big != 0 || len(c.streams) != 0 {
				return false
			}
		}
		return true
	})
}

// Whatever happens to a stream at once, it has a place exactly where it lives.
func TestStreamsKeepTheirPlaces(t *testing.T) {
	w := newWorld(t, func(_ *ServerConfig, _ *ClientConfig, tm *ClientTuning) { tm.Heavy = 64 << 10 })
	target := endless(t)
	var all []*stream
	for range 12 {
		s, err := w.dial(t.Context(), target)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		go func() { _, _ = s.in.WriteTo(io.Discard) }()
		all = append(all, s)
		w.pool.mu.Lock()
		carriers := slices.Clone(w.pool.carriers)
		w.pool.mu.Unlock()
		for _, c := range carriers {
			go w.pool.evacuate(c)
		}
	}
	w.wait(t, "all to find their places", func() bool {
		w.pool.mu.Lock()
		defer w.pool.mu.Unlock()
		for _, s := range all {
			at := s.carrier
			if s.moved.Load() {
				s.mu.Lock()
				at = s.other
				s.mu.Unlock()
			}
			if !at.streams[s.meter] || !s.meter.big || s.meter.at != at {
				return false
			}
		}
		return true
	})
}

// Transfers that leave HTTP/3 at the same moment do not all end up in the connection that is there first.
func TestTogetherOnWideLine(t *testing.T) {
	for wide, want := range map[bool]int{true: 2, false: 1} {
		w, _ := quicWorld(t, nil)
		if err := w.roundTrip(t, echoServer(t), 100); err != nil {
			t.Fatal(err)
		}
		w.pool.mu.Lock()
		w.pool.wide = wide
		quic := w.pool.carriers[0]
		w.pool.mu.Unlock()
		var all sync.WaitGroup
		for range 8 {
			all.Go(func() {
				if w.pool.place(quic, &meter{}) == nil {
					t.Error("there is no place")
				}
			})
		}
		all.Wait()
		w.pool.mu.Lock()
		tcp, most := 0, 0
		for _, c := range w.pool.carriers {
			if !c.quic() {
				tcp, most = tcp+1, max(most, c.big)
			}
		}
		w.pool.mu.Unlock()
		if tcp != want || most != 8/want {
			t.Errorf("wide %v: %d connections, up to %d in one", wide, tcp, most)
		}
	}
}
