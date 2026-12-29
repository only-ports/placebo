package placebo

import (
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
		packets: uint32(p.sent / 1400), repeated: uint32(float64(p.sent/1400) * p.loss)}, true
}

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

func TestGovernorLeavesLossyLines(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, loss := range []float64{0, 0.02} {
			line := &pretended{rate: 100e6 / 8, rtt: 60 * time.Millisecond, loss: loss}
			g := &governor{line: line}
			for start := time.Now(); time.Since(start) < 3*time.Second && !g.away.After(time.Now()); {
				n := g.atOnce()
				g.pass(n)
				line.settle()
				line.sent += int64(n)
				g.wrote(n)
			}
			if gone := g.away.After(time.Now()); gone != (loss > 0) {
				t.Errorf("%.0f%% loss: gone %v", 100*loss, gone)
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
