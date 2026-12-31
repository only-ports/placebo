package placebo

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/only-ports/placebo/internal/uquic"
)

// udpRelay is a network path for HTTP/3 that can stop passing packets.
type udpRelay struct {
	c      net.PacketConn
	frozen atomic.Bool
	bad    atomic.Bool  // loses, repeats and delays packets
	seen   atomic.Int32 // packets from clients
}

func newUDPRelay(t *testing.T, upstream string) *udpRelay {
	t.Helper()
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	r := &udpRelay{c: c}
	go func() {
		ways := map[string]net.Conn{}
		b := make([]byte, 2000)
		for {
			n, from, err := c.ReadFrom(b)
			if err != nil {
				return
			}
			r.seen.Add(1)
			if r.frozen.Load() {
				continue
			}
			up := ways[from.String()]
			if up == nil {
				if up, err = net.Dial("udp", upstream); err != nil {
					continue
				}
				t.Cleanup(func() { up.Close() })
				ways[from.String()] = up
				go func() {
					b := make([]byte, 2000)
					for {
						n, err := up.Read(b)
						if err != nil {
							return
						}
						if !r.frozen.Load() {
							r.pass(b[:n], func(p []byte) { _, _ = c.WriteTo(p, from) })
						}
					}
				}()
			}
			r.pass(b[:n], func(p []byte) { _, _ = up.Write(p) })
		}
	}()
	return r
}

func (r *udpRelay) pass(p []byte, send func([]byte)) {
	if !r.bad.Load() {
		send(p)
		return
	}
	switch n := rand.IntN(100); {
	case n < 4:
	case n < 6:
		send(p)
		send(p)
	case n < 9:
		late := bytes.Clone(p)
		time.AfterFunc(time.Duration(rand.IntN(15))*time.Millisecond, func() { send(late) })
	default:
		send(p)
	}
}

// Whatever the line does to packets, nothing breaks and nothing is lost.
func TestQUICOverBadLine(t *testing.T) {
	withBBR(t, false) // everything stays in HTTP/3
	w, r := quicWorld(t, nil)
	r.bad.Store(true)
	echo := echoServer(t)
	for range 4 {
		var all sync.WaitGroup
		for i := range 4 {
			all.Go(func() {
				if err := w.roundTrip(t, echo, 700<<10+i); err != nil {
					t.Error(err)
				}
			})
		}
		all.Wait()
	}
	if w.happened(Disconnected) || w.happened(Frozen) {
		t.Error("the connection broke")
	}
}

// quicWorld is a world whose server speaks HTTP/3 too.
func quicWorld(t *testing.T, change func(*ServerConfig, *ClientConfig, *ClientTuning)) (*world, *udpRelay) {
	t.Helper()
	w := newWorld(t, change)
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = w.server.ServeQUIC(socket) }()
	r := newUDPRelay(t, socket.LocalAddr().String())
	w.pool.mu.Lock()
	w.pool.cfg.QUIC = []string{r.c.LocalAddr().String()}
	w.pool.mu.Unlock()
	return w, r
}

func (w *world) ways() (quic, tcp int) {
	w.pool.mu.Lock()
	defer w.pool.mu.Unlock()
	for _, c := range w.pool.carriers {
		if strings.HasPrefix(c.addr, quicPrefix) {
			quic++
		} else {
			tcp++
		}
	}
	return
}

func TestQUIC(t *testing.T) {
	w, _ := quicWorld(t, nil)
	echo := echoServer(t)
	var all sync.WaitGroup
	for i := range 20 {
		all.Go(func() {
			if err := w.roundTrip(t, echo, i*5000); err != nil {
				t.Errorf("stream %d: %v", i, err)
			}
		})
	}
	all.Wait()
	if q, tcp := w.ways(); q != 1 || tcp != 0 {
		t.Errorf("%d connections by HTTP/3, %d by HTTP/2", q, tcp)
	}
}

// withBBR runs a test as if the kernel had BBR or not.
func withBBR(t *testing.T, has bool) {
	old := kernelHasBBR
	kernelHasBBR = func() bool { return has }
	t.Cleanup(func() { kernelHasBBR = old })
}

func TestBigTransfersStayInQUIC(t *testing.T) {
	withBBR(t, false)
	w, _ := quicWorld(t, nil)
	if err := w.roundTrip(t, echoServer(t), 3<<20); err != nil {
		t.Error(err)
	}
	w.pool.mu.Lock()
	defer w.pool.mu.Unlock()
	for _, c := range w.pool.carriers {
		if !c.quic() && c.watch.in.Load() > 100<<10 {
			t.Error("the transfer went to TCP without BBR")
		}
	}
}

func TestQUICGivesBigTransfersToTCP(t *testing.T) {
	withBBR(t, true)
	w, _ := quicWorld(t, nil)
	echo := echoServer(t)
	var all sync.WaitGroup
	for i := range 6 {
		all.Go(func() {
			if err := w.roundTrip(t, echo, 3<<20+i); err != nil {
				t.Error(err)
			}
		})
	}
	all.Wait()
	if q, tcp := w.ways(); q != 1 || tcp != 1 {
		t.Errorf("%d connections by HTTP/3, %d by HTTP/2", q, tcp)
	}
}

func TestQUICBlocked(t *testing.T) {
	w, r := quicWorld(t, func(_ *ServerConfig, _ *ClientConfig, tm *ClientTuning) { tm.HurryQUIC = 50 * time.Millisecond })
	r.frozen.Store(true)
	start := time.Now()
	if err := w.roundTrip(t, echoServer(t), 1000); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 500*time.Millisecond {
		t.Errorf("a network without QUIC costs %v", took)
	}
	if q, tcp := w.ways(); q != 0 || tcp != 1 {
		t.Errorf("%d connections by HTTP/3, %d by HTTP/2", q, tcp)
	}
	if w.pool.addresses(false)[0] != w.cl.Addresses[0] {
		t.Error("QUIC will be tried first again")
	}
}

// One lost packet lets TCP win the race, which must not decide about the whole session.
func TestQUICComesLate(t *testing.T) {
	w, r := quicWorld(t, func(_ *ServerConfig, _ *ClientConfig, tm *ClientTuning) { tm.HurryQUIC = 50 * time.Millisecond })
	r.frozen.Store(true)
	echo := echoServer(t)
	if err := w.roundTrip(t, echo, 1000); err != nil {
		t.Fatal(err)
	}
	if q, tcp := w.ways(); q != 0 || tcp != 1 {
		t.Fatalf("%d connections by HTTP/3, %d by HTTP/2", q, tcp)
	}
	r.frozen.Store(false)
	w.wait(t, "HTTP/3", func() bool { q, _ := w.ways(); return q == 1 })
	before := r.seen.Load()
	if err := w.roundTrip(t, echo, 100<<10); err != nil {
		t.Fatal(err)
	}
	if n := r.seen.Load() - before; n < 50 {
		t.Errorf("only %d packets by HTTP/3", n)
	}
}

func TestQUICFreezes(t *testing.T) {
	w, r := quicWorld(t, func(_ *ServerConfig, _ *ClientConfig, tm *ClientTuning) { tm.HurryQUIC = 50 * time.Millisecond })
	echo := echoServer(t)
	if err := w.roundTrip(t, echo, 1000); err != nil {
		t.Fatal(err)
	}
	r.frozen.Store(true)
	start := time.Now()
	if err := w.roundTrip(t, echo, 1000); err != nil || time.Since(start) > 2*time.Second {
		t.Errorf("%v after %v", err, time.Since(start))
	}
	if !w.happened(Frozen) {
		t.Error("nobody has noticed")
	}
}

func TestQUICDatagrams(t *testing.T) {
	w, _ := quicWorld(t, nil)
	s, err := w.client.DialContext(t.Context(), "udp", echoUDP(t, 'q'))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	_ = s.SetDeadline(time.Now().Add(5 * time.Second))
	b := make([]byte, 20000)
	for _, size := range []int{0, 1, 160, 1000, 1400, 9000} { // the last ones do not fit into a packet
		p := bytes.Repeat([]byte{7}, size)
		if _, err := s.Write(p); err != nil {
			t.Fatal(err)
		}
		n, err := s.Read(b)
		if err != nil || n != size+1 {
			t.Errorf("%d bytes came back as %d, %v", size, n, err)
		}
	}
}

func TestQUICBreakIsNotACleanEnd(t *testing.T) {
	w, _ := quicWorld(t, nil)
	ln := listen(t)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		_, _ = c.Write([]byte("partial"))
		time.Sleep(50 * time.Millisecond)
		_ = c.(*net.TCPConn).SetLinger(0)
		c.Close()
	}()
	c := w.connect(t, ln.Addr().String())
	if got, err := io.ReadAll(c); err == nil {
		t.Errorf("a reset looks like a clean end after %q", got)
	}
}

func TestQUICWrongKey(t *testing.T) {
	w, r := quicWorld(t, nil)
	cl := w.cl
	cl.Key, cl.QUIC = NewKey(), []string{r.c.LocalAddr().String()}
	c, err := NewClient(cl)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.DialContext(t.Context(), "tcp", "a.test:1"); ReasonOf(err) != ReasonKey {
		t.Error(err)
	}
}

func TestQUICRemovedKey(t *testing.T) {
	w, _ := quicWorld(t, func(_ *ServerConfig, c *ClientConfig, _ *ClientTuning) { c.Connections = 1 })
	d, err := w.client.DialContext(context.Background(), "tcp", endless(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, err := io.CopyN(io.Discard, d, 1<<20); err != nil {
		t.Fatal(err)
	}
	if err := w.server.SetAccess(nil); err != nil {
		t.Fatal(err)
	}
	_ = d.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.Copy(io.Discard, d); err == nil || isTimeout(err) {
		t.Errorf("a removed key goes on: %v", err)
	}
}

// A call must not notice single losses, nor hear anything twice.
func TestRepeatedDatagrams(t *testing.T) {
	var r repeater
	var s sieve
	now := time.Now()
	var got []byte
	for i := range 200 {
		b := r.pack([]byte{byte(i), 1, 2}, now)
		now = now.Add(20 * time.Millisecond)
		if i%3 == 2 {
			continue // lost
		}
		for _, d := range s.fresh(b) {
			got = append(got, d[0])
		}
		if s.fresh(b) != nil {
			t.Fatal("the same packet counts twice")
		}
	}
	for i, x := range got {
		if int(x) != i {
			t.Fatalf("number %d came as %d", x, i)
		}
	}
	if len(got) < 199 {
		t.Errorf("%d of 200", len(got))
	}
	// A transfer is not repeated, and neither is what is large.
	r = repeater{}
	size := 0
	for range 1000 {
		size += len(r.pack(make([]byte, 100), now))
		now = now.Add(time.Millisecond)
	}
	if size > 115*1000 {
		t.Errorf("%d bytes for 100000", size)
	}
	if n := len(r.pack(make([]byte, 1000), now)); n > 1004 {
		t.Error(n)
	}
	for _, b := range [][]byte{nil, {1}, {1, 2, 3}, {0, 9, 255, 255, 1}} {
		s.fresh(b)
	}
}

// A stream that is quiet for long keeps its connection.
func TestQUICKeepsQuietStreams(t *testing.T) {
	w, r := quicWorld(t, func(_ *ServerConfig, _ *ClientConfig, tm *ClientTuning) { tm.KeepQUIC = 100 * time.Millisecond })
	s, err := w.dial(t.Context(), silentServer(t))
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	before := r.seen.Load()
	time.Sleep(500 * time.Millisecond)
	if n := r.seen.Load() - before; n < 3 {
		t.Errorf("%d packets, no sign of life", n)
	}
	s.Close()
	time.Sleep(200 * time.Millisecond)
	before = r.seen.Load()
	time.Sleep(400 * time.Millisecond)
	if n := r.seen.Load() - before; n > 1 {
		t.Errorf("%d packets without a stream", n)
	}
}

// Nobody but the server itself tells clients of HTTP/3 that it stops: the kernel does that only for TCP.
func TestStoppedServerSaysGoodbye(t *testing.T) {
	target := listen(t)
	go func() {
		for {
			c, err := target.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	for range 5 {
		w := newWorld(t, nil)
		packets, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() { _ = w.server.ServeQUIC(packets) }()
		cfg := w.cl
		cfg.QUIC = []string{packets.LocalAddr().String()}
		cfg.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			if network != "udp" {
				return nil, errors.New("only HTTP/3")
			}
			return new(net.Dialer).DialContext(ctx, network, address)
		}
		c, err := NewClient(cfg)
		if err != nil {
			t.Fatal(err)
		}
		conn, err := c.DialContext(t.Context(), "tcp", target.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
		start := time.Now()
		w.server.Close()
		took := time.Since(start)
		_, err = conn.Read(make([]byte, 1))
		if waited := time.Since(start); err == nil || waited > time.Second {
			t.Errorf("the client noticed after %v: %v", waited, err)
		}
		if took > time.Second {
			t.Error("closing took", took)
		}
		c.Close()
	}
}

func TestCubicRecovers(t *testing.T) {
	for _, c := range []struct {
		mbit float64
		rtt  time.Duration
		want time.Duration
	}{{20, 30 * time.Millisecond, 3400 * time.Millisecond}, {100, 30 * time.Millisecond, 5900 * time.Millisecond}, {300, 60 * time.Millisecond, 10600 * time.Millisecond}} {
		if got := cubicRecovers(c.mbit*1e6/8, c.rtt); (got - c.want).Abs() > 100*time.Millisecond {
			t.Errorf("%v Mbit/s, %v: %v, not %v", c.mbit, c.rtt, got, c.want)
		}
	}
}

// Without BBR an upload goes to TCP when the line has lost nothing for long enough, and only then.
func TestUploadsWithoutBBR(t *testing.T) {
	withBBR(t, false)
	old, holds := betterHere, kernelHolds
	t.Cleanup(func() { betterHere, kernelHolds = old, holds })
	betterHere = func(*quic.Conn, bool) bool { return false } // the server has it
	for _, c := range []struct {
		name             string
		bad, slow, moves bool
		holds            float64
		slowest, atMost  time.Duration
	}{{"clean line", false, false, true, 1 << 30, 500 * time.Millisecond, 15 * time.Second},
		{"bad line", true, false, false, 1 << 30, 0, 5 * time.Second},
		{"slow line", false, true, false, 1 << 30, 0, 5 * time.Second},
		{"kernel that does not tell", false, false, false, 0, 0, 5 * time.Second}} {
		t.Run(c.name, func(t *testing.T) {
			kernelHolds = func() float64 { return c.holds }
			w, r := quicWorld(t, nil)
			r.bad.Store(c.bad)
			s, err := w.dial(t.Context(), drain(t))
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			start, chunk := time.Now(), make([]byte, 16<<10)
			for time.Since(start) < c.atMost && !s.moved.Load() {
				if _, err := s.out.Write(chunk); err != nil {
					t.Fatal(err)
				}
				if !c.slow {
					continue
				}
				time.Sleep(4 * time.Millisecond) // some 30 Mbit/s
			}
			if s.moved.Load() != c.moves {
				t.Error("the upload has moved:", !c.moves)
			}
			if took := time.Since(start); took < c.slowest {
				t.Error("it has moved after", took)
			}
		})
	}
}

// drain takes everything.
func drain(t *testing.T) string {
	ln := listen(t)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(io.Discard, c); c.Close() }()
		}
	}()
	return ln.Addr().String()
}
