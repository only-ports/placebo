package placebo

import (
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

// pretended is a line of a fixed speed with a queue without an end, and a kernel that sends
// at twice its speed when it may.
type pretended struct {
	rate    float64
	rtt     time.Duration
	sent    float64
	arrived float64
	past    []arrival // the last round trip
	loss    float64
	late    float64 // the part of its speed that a kernel does not reach
	slow    float64 // what the application has per second, 0 means enough

	restarts int
	busy     time.Duration
	pacing   float64
	queue    []time.Duration // at every step
}

type arrival struct {
	at      time.Time
	arrived float64
}

func (p *pretended) step(d time.Duration) {
	time.Sleep(d)
	speed := 2 * p.rate
	if p.pacing > 0 {
		speed = min(speed, p.pacing*(1-p.late))
	}
	if p.slow > 0 {
		speed = min(speed, p.slow)
	}
	p.sent += speed * (1 - p.loss) * d.Seconds()
	p.busy += d
	p.arrived = min(p.sent, p.arrived+p.rate*d.Seconds())
	p.past = append(p.past, arrival{time.Now(), p.arrived})
	for len(p.past) > 1 && time.Since(p.past[1].at) >= p.rtt {
		p.past = p.past[1:]
	}
	p.queue = append(p.queue, p.waits())
}

func (p *pretended) waits() time.Duration {
	return time.Duration((p.sent - p.arrived) / p.rate * float64(time.Second))
}

func (p *pretended) look() (lineState, bool) {
	acked := 0.0
	if len(p.past) > 0 && time.Since(p.past[0].at) >= p.rtt {
		acked = p.past[0].arrived
	}
	all := p.sent / (1 - p.loss) / 1400
	return lineState{waiting: int64(p.sent - acked), delivered: uint64(acked), minRTT: p.rtt, rtt: p.rtt + p.waits(),
		packets: uint32(all), repeated: uint32(all * p.loss), busy: p.busy}, true
}

func (p *pretended) restart() { p.restarts++ }

func (p *pretended) pace(speed float64) { p.pacing = speed }

// transfer sends for so long and returns what part of the line was used, and how long
// packets have waited in nine of ten cases.
func (p *pretended) transfer(g *governor, last time.Duration) (float64, time.Duration) {
	before := p.arrived
	p.queue = nil
	for start := time.Now(); time.Since(start) < last; {
		g.pass()
		p.step(time.Millisecond)
	}
	slices.Sort(p.queue)
	return (p.arrived - before) / p.rate / last.Seconds(), p.queue[len(p.queue)*9/10]
}

func TestGovernor(t *testing.T) {
	for name, line := range map[string]pretended{
		"usual":      {rate: 100e6 / 8, rtt: 60 * time.Millisecond},
		"lossy":      {rate: 100e6 / 8, rtt: 60 * time.Millisecond, loss: 0.03},
		"wide":       {rate: 700e6 / 8, rtt: 110 * time.Millisecond},
		"near, fast": {rate: 700e6 / 8, rtt: 8 * time.Millisecond},
		"slow":       {rate: 4e6 / 8, rtt: 80 * time.Millisecond},
		"slow timer": {rate: 700e6 / 8, rtt: 10 * time.Millisecond, late: 0.11},
	} {
		synctest.Test(t, func(t *testing.T) {
			g := &governor{line: &line}
			g.begins()
			line.transfer(g, 2*time.Second)
			share, waits := line.transfer(g, 10*time.Second)
			t.Logf("%s: %.0f%% of the line, waits %v", name, 100*share, waits)
			if share < 0.95 || waits > line.rtt/4+4*time.Millisecond {
				t.Errorf("%s: %.0f%% of the line, waits %v", name, 100*share, waits)
			}
			line.rate /= 2
			line.transfer(g, 2*time.Second)
			if share, waits = line.transfer(g, 10*time.Second); share < 0.9 || waits > line.rtt/4+4*time.Millisecond {
				t.Errorf("%s, then half as fast: %.0f%% of the line, waits %v", name, 100*share, waits)
			}
			line.rate *= 4
			line.transfer(g, 2*time.Second)
			if share, _ = line.transfer(g, 10*time.Second); share < 0.9 {
				t.Errorf("%s, then twice as fast: %.0f%% of the line", name, 100*share)
			}
		})
	}
}

// What another connection has found out may be far too little.
func TestGovernorLearnsAndGrows(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		line := &pretended{rate: 700e6 / 8, rtt: 100 * time.Millisecond}
		g := &governor{line: line}
		g.learn(150e6/8, line.rtt)
		g.begins()
		if line.pacing == 0 {
			t.Error("what was learned is forgotten")
		}
		line.transfer(g, 3*time.Second)
		if g.best < 0.95*line.rate {
			t.Errorf("%.0f Mbit/s of 700", g.best*8/1e6)
		}
	})
}

// On a limit that is far too low the kernel takes the next piece only after many round trips. The limit has to go all the same.
func TestGovernorDoesNotGetStuck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		line := &pretended{rate: 300e6 / 8, rtt: 30 * time.Millisecond}
		g := &governor{line: line}
		g.learn(5e6/8, line.rtt)
		for start := time.Now(); time.Since(start) < 5*time.Second; {
			g.pass()
			for from := line.sent; line.sent < from+128<<10; {
				line.step(time.Millisecond)
			}
		}
		if g.best < 0.9*line.rate {
			t.Errorf("%.0f Mbit/s of 300", g.best*8/1e6)
		}
	})
}

// An application that has little to send says nothing about the line, and what comes after
// a transfer is not held back.
func TestGovernorDoesNotGuess(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		line := &pretended{rate: 100e6 / 8, rtt: 60 * time.Millisecond}
		g := &governor{line: line}
		g.begins()
		line.transfer(g, 5*time.Second)
		line.slow = line.rate / 20
		line.transfer(g, 5*time.Second)
		line.slow = 0
		if share, _ := line.transfer(g, time.Second); share < 0.7 {
			t.Errorf("%.0f%% of the line after a slow part", 100*share)
		}
		time.Sleep(2 * governorIdle)
		g.others()
		if line.pacing != 0 {
			t.Error("others are held back")
		}
	})
}
