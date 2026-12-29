package placebo

import (
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

// pretended is a line of a fixed speed with a queue without an end.
type pretended struct {
	rate    float64
	rtt     time.Duration
	sent    int64
	arrived float64
	past    []arrival // the last round trip
	loss    float64

	restarts int
	pacing   float64
}

type arrival struct {
	at      time.Time
	arrived float64
}

// settle returns what has been acknowledged by now.
func (p *pretended) settle() float64 {
	now := time.Now()
	if n := len(p.past); n > 0 {
		p.arrived = min(float64(p.sent), p.arrived+p.rate*now.Sub(p.past[n-1].at).Seconds())
	}
	p.past = append(p.past, arrival{now, p.arrived})
	for len(p.past) > 1 && now.Sub(p.past[1].at) >= p.rtt {
		p.past = p.past[1:]
	}
	if now.Sub(p.past[0].at) < p.rtt {
		return 0
	}
	return p.past[0].arrived
}

func (p *pretended) look() (lineState, bool) {
	acked := p.settle()
	return lineState{waiting: p.sent - int64(acked), delivered: uint64(acked), minRTT: p.rtt,
		rtt:     p.rtt + time.Duration((float64(p.sent)-p.arrived)/p.rate*float64(time.Second)),
		packets: uint32(p.sent / 1400), repeated: uint32(float64(p.sent/1400) * p.loss)}, true
}

func (p *pretended) restart() { p.restarts++ }

func (p *pretended) pace(speed float64) { p.pacing = speed }

// What another connection has found out may be far too little.
func TestGovernorLearnsAndGrows(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		line := &pretended{rate: 700e6 / 8, rtt: 100 * time.Millisecond}
		g := &governor{line: line}
		g.learn(150e6/8, line.rtt)
		start := time.Now()
		for time.Since(start) < 3*time.Second {
			n := g.atOnce()
			g.pass(n)
			line.settle()
			line.sent += int64(n)
			g.wrote(n)
		}
		if g.best < 0.95*line.rate {
			t.Errorf("%.0f Mbit/s of 700", g.best*8/1e6)
		}
	})
}

// Where packets are lost the speed is limited, close to what the line can do.
func TestGovernorOnLossyLines(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, loss := range []float64{0, 0.02} {
			line := &pretended{rate: 100e6 / 8, rtt: 60 * time.Millisecond, loss: loss}
			g := &governor{line: line}
			var queue []time.Duration
			for start := time.Now(); time.Since(start) < 10*time.Second; {
				n := g.atOnce()
				g.pass(n)
				line.settle()
				line.sent += int64(n)
				g.wrote(n)
				if line.pacing > 0 { // this is what the kernel does
					time.Sleep(time.Duration(float64(n) / line.pacing * float64(time.Second)))
				} else if line.loss > 0 {
					time.Sleep(time.Duration(float64(n) / line.rate / 2 * float64(time.Second)))
				}
				if time.Since(start) > 5*time.Second {
					queue = append(queue, time.Duration((float64(line.sent)-line.arrived)/line.rate*float64(time.Second)))
				}
			}
			slices.Sort(queue)
			if got := line.arrived / 10 / line.rate; got < 0.9 {
				t.Errorf("%.0f%% loss: %.0f%% of the line", 100*loss, 100*got)
			}
			if q := queue[len(queue)*9/10]; q > 40*time.Millisecond {
				t.Errorf("%.0f%% loss: a queue of %v", 100*loss, q)
			}
			if paced := line.pacing > 0; paced != (loss > 0) {
				t.Errorf("%.0f%% loss: paced %v", 100*loss, paced)
			}
		}
	})
}

func TestGovernor(t *testing.T) {
	for name, line := range map[string]*pretended{
		"usual":         {rate: 100e6 / 8, rtt: 60 * time.Millisecond},
		"fast and near": {rate: 700e6 / 8, rtt: 7 * time.Millisecond},
		"slow":          {rate: 5e6 / 8, rtt: 100 * time.Millisecond},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				g := &governor{line: line}
				start := time.Now()
				var middle float64
				for time.Since(start) < 10*time.Second {
					n := g.atOnce()
					g.pass(n)
					line.settle()
					line.sent += int64(n)
					g.wrote(n)
					if time.Since(start) < 5*time.Second {
						middle = line.arrived
					}
				}
				queued := float64(line.sent) - line.arrived
				t.Logf("%.0f%% of the line, %.0f ms in the queue", 100*(line.arrived-middle)/5/line.rate, 1000*queued/line.rate)
				if line.arrived-middle < 0.97*5*line.rate {
					t.Error("the line is not full")
				}
				if queued/line.rate > 0.25*line.rtt.Seconds()+max(3*governorPiece.Seconds(), 3*sentData/line.rate) {
					t.Error("the queue is too long")
				}
			})
		})
	}
}

// The kernel has to look for the speed again where it has given up too early, but not all
// the time.
func TestGovernorRestarts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, loss := range []float64{0, 0.02} {
			line := &pretended{rate: 100e6 / 8, rtt: 60 * time.Millisecond, loss: loss, sent: 1 << 20}
			g := &governor{line: line}
			for range 100 {
				g.begins()
				time.Sleep(210 * time.Millisecond)
			}
			if want := map[bool]int{true: 3}[loss > 0]; line.restarts != want {
				t.Errorf("%.0f%% loss: %d times instead of %d", 100*loss, line.restarts, want)
			}
		}
	})
}
