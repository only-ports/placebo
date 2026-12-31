package placebo

import (
	"sync"
	"testing"
	"testing/synctest"
	"time"

	quic "github.com/only-ports/placebo/internal/uquic"
)

func TestGauge(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := &gauge{}
		if g.speed() != 0 {
			t.Error("a speed of nothing")
		}
		for range 10 { // the slow start
			_, _ = g.Write(make([]byte, compareSkips/10+1))
			time.Sleep(time.Second)
		}
		for range 100 {
			_, _ = g.Write(make([]byte, 100_000))
			time.Sleep(10 * time.Millisecond)
		}
		if got := g.speed(); got < 5e6 || got > 11e6 {
			t.Errorf("%.0f bytes per second, not 10 million", got)
		}
	})
}

// The server takes the line for a bad one. The client measures TCP once for all transfers and has its way, or gives in.
func TestClientMeasuresTCP(t *testing.T) {
	withBBR(t, true)
	old := betterHere
	betterHere = func(_ *quic.Conn, isTCPFaster bool) bool { return !isTCPFaster }
	t.Cleanup(func() { betterHere = old })
	for name, speed := range map[string]int64{"QUIC is slow": 1000, "QUIC is fast": 1 << 50} {
		t.Run(name, func(t *testing.T) {
			w, _ := quicWorld(t, nil)
			echo := echoServer(t)
			if err := w.roundTrip(t, echo, 100); err != nil {
				t.Fatal(err)
			}
			if err := w.pool.connect(true); err != nil {
				t.Fatal(err)
			}
			var byQUIC, byTCP *carrier
			w.pool.mu.Lock()
			for _, c := range w.pool.carriers {
				if c.quic() {
					byQUIC = c
				} else {
					byTCP = c
				}
			}
			w.pool.mu.Unlock()
			byQUIC.down.best.Store(speed)
			want := name == "QUIC is slow"
			var all sync.WaitGroup
			for range 3 {
				all.Go(func() {
					if got := w.client.isFaster(byTCP, byQUIC); got != want {
						t.Error("TCP is faster:", got)
					}
				})
			}
			all.Wait()
			if state := w.client.Status().QUIC; (state == QUICSlow) != want || state == QUICUnknown {
				t.Errorf("QUIC: %q", state)
			}
			if n := byTCP.watch.in.Load(); n < compareChecks*maxCheck || n > compareChecks*maxCheck*3/2 {
				t.Errorf("measuring once took %d bytes", n)
			}
			before := byTCP.watch.in.Load()
			if err := w.roundTrip(t, echo, 16<<20); err != nil {
				t.Error(err)
			}
			if moved := byTCP.watch.in.Load()-before > 1<<20; moved != want {
				t.Error("the transfer has moved:", moved)
			}
			w.pool.reset()
			if w.pool.knowsFaster() {
				t.Error("another network is another matter")
			}
		})
	}
}

// Many transfers share a slow line, and each of them gets little. They leave all the same, and whoever comes later does not wait.
func TestManySlowTransfersAreBig(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := &pool{t: DefaultClientTuning()}
		quic, tcp := &carrier{addr: quicPrefix + "a", rtt: 30 * time.Millisecond}, &carrier{addr: "a", rtt: 30 * time.Millisecond}
		newStream := func() *stream {
			return &stream{client: &Client{pool: p}, id: streamID{1}, meter: &meter{}, carrier: quic}
		}
		// leaves tells when the first of them does, at a speed of all together in bytes per second.
		leaves := func(count int, speed float64) time.Duration {
			quic.down = run{}
			start, all := time.Now(), []*stream{}
			for range count {
				all = append(all, newStream())
			}
			for time.Since(start) < 20*time.Second {
				time.Sleep(10 * time.Millisecond)
				for _, s := range all {
					if s.isBig(quic, &s.meter.down, &quic.down, int(speed/100)/count) {
						return time.Since(start)
					}
				}
			}
			return 0
		}
		if got := leaves(16, 4e6); got < 500*time.Millisecond || got > 1500*time.Millisecond {
			t.Error("sixteen leave after", got)
		}
		if got := leaves(16, 60e6); got < 300*time.Millisecond {
			t.Error("a page with pictures leaves after", got)
		}
		p.learn(4e6, 5e6)
		if p.knowsFaster() {
			t.Error("a little faster is not worth it")
		}
		p.learn(4e6, 30e6)
		if got := leaves(16, 4e6); got == 0 || got > 600*time.Millisecond {
			t.Error("the next ones leave after", got)
		}
		s := newStream()
		if s.isBig(tcp, &s.meter.down, &tcp.down, 512<<10) {
			t.Error("small in TCP")
		}
		time.Sleep(p.t.Penalty)
		if p.knowsFaster() {
			t.Error("it is not known for ever")
		}
	})
}
