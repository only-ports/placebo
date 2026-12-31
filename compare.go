package placebo

import (
	"context"
	"sync"
	"time"
)

// comparison tells if TCP is much faster than QUIC on a network. Some networks recognize QUIC and give it little, and from
// one of the two connections alone that looks like a bad line.
type comparison struct {
	at       time.Time
	done     chan struct{}
	isFaster bool // once it is done
}

const (
	compareChecks = 4       // of maxCheck bytes, at once
	compareSkips  = 1 << 20 // bytes at the start, a new connection is slow
	compareTimes  = 1.5     // as fast is worth a change
	compareLimit  = 3 * time.Second
)

// knowsFaster is what has been found out lately.
func (p *pool) knowsFaster() bool { return time.Now().UnixNano() < p.fasterUntil.Load() }

// learn compares what transfers have got by QUIC with what the same ones get by TCP, in bytes per second.
func (p *pool) learn(quic, tcp float64) {
	if quic > 0 && tcp > compareTimes*quic && !p.knowsFaster() {
		p.fasterUntil.Store(time.Now().Add(p.t.Penalty).UnixNano())
	}
}

// isFaster measures if a connection by TCP is much faster than what a transfer gets in the one by QUIC right now. One answer
// is enough for all transfers and for some minutes.
func (c *Client) isFaster(tcp, quic *carrier) bool {
	p := c.pool
	p.mu.Lock()
	last := p.compared
	isOld := last == nil || time.Since(last.at) > p.t.Penalty
	if isOld {
		last = &comparison{at: time.Now(), done: make(chan struct{})}
		p.compared = last
	}
	p.mu.Unlock()
	if isOld {
		if speed := quic.down.speed(); speed > 0 {
			p.learn(speed, c.measure(tcp))
		}
		last.isFaster = p.knowsFaster()
		close(last.done)
	}
	<-last.done
	return last.isFaster
}

// measure returns how fast data comes through a connection, in bytes per second.
func (c *Client) measure(to *carrier) float64 {
	ctx, cancel := context.WithTimeout(context.Background(), compareLimit)
	defer cancel()
	g := &gauge{}
	var all sync.WaitGroup
	for range compareChecks {
		m := &meter{}
		c.pool.mu.Lock()
		to.streams[m] = true
		c.pool.mu.Unlock()
		all.Go(func() {
			s, err := c.request(ctx, to, m, request{version: newestVersion, kind: kindCheck, size: maxCheck}, nil)
			if err != nil {
				return
			}
			defer s.Close()
			defer context.AfterFunc(ctx, func() { s.Close() })()
			_, _ = s.in.WriteTo(g)
		})
	}
	all.Wait()
	return g.speed()
}

// gauge measures what is written to it, without the slow start.
type gauge struct {
	mu          sync.Mutex
	all, before int
	from, last  time.Time
}

func (g *gauge) Write(b []byte) (int, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.all, g.last = g.all+len(b), time.Now()
	if g.from.IsZero() && g.all >= compareSkips {
		g.from, g.before = g.last, g.all
	}
	return len(b), nil
}

func (g *gauge) speed() float64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	return float64(g.all-g.before) / max(g.last.Sub(g.from).Seconds(), 1e-3)
}
