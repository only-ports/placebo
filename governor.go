package placebo

import (
	"sync"
	"time"
)

// governor keeps a big transfer from filling the queues on its way. The kernel lets twice
// as much be on the way as the line holds, so half of it waits in a queue, and with it
// everything else that goes there: a call, a page, a game. The governor measures the line
// and stops writing earlier. That costs no speed as long as the line is full.
type governor struct {
	line interface{ look() (lineState, bool) } // the connection as the kernel sees it, false if it does not tell

	mu       sync.Mutex
	limit    int64
	promised int64 // to those who have passed and not written yet
	last     lineState
	lastAt   time.Time
	rates    []float64 // bytes per second, of the last rounds that filled the line
	best     float64
	grows    int // rounds without growth, the line is full after some
	full     bool

	judged lineState // when losses were looked at last
	away   time.Time // does nothing until then
}

type lineState struct {
	waiting   int64  // bytes on the way or to be sent. Those that have arrived behind a lost one do not count
	delivered uint64 // bytes since the start, with them
	minRTT    time.Duration

	packets, repeated uint32 // since the start
}

const (
	governorRounds = 10
	governorStart  = 3.0 // times what the line holds, while its speed is not known yet
	governorGrow   = 2.0 // when it has turned out to be faster than thought
	governorSteady = 1.2 // later
	// A kernel that repairs losses all the time lets only as much be on its way as there is
	// already. Held back by a governor that becomes less and less, so on a line that loses
	// packets by itself the queue has to stay.
	governorLossy  = 0.004 // of the packets
	governorJudge  = 300   // packets
	governorLeaves = 30 * time.Second

	governorNear  = 3 * time.Millisecond
	governorPiece = 5 * time.Millisecond // of the line, how much is written at once
	governorFirst = 256 << 10            // at least, until the speed is known
)

// pass waits until n bytes more may be written. When they are, wrote has to be called.
func (g *governor) pass(n int) {
	for {
		g.mu.Lock()
		now, ok := g.line.look()
		if !ok || now.minRTT == 0 {
			g.mu.Unlock()
			return
		}
		waiting := now.waiting + g.promised // several streams may ask at once
		g.look(now, waiting)
		if g.away.After(time.Now()) {
			g.promised += int64(n)
			g.mu.Unlock()
			return
		}
		limit, best := g.limit, g.best
		if !g.full {
			limit = max(limit, governorFirst)
		}
		limit = max(limit, sentData)
		if waiting < limit || waiting == 0 {
			g.promised += int64(n)
			g.mu.Unlock()
			return
		}
		g.mu.Unlock()
		pause := 2 * time.Millisecond
		if best > 0 {
			pause = time.Duration(float64(waiting-limit) / best * float64(time.Second))
		}
		time.Sleep(min(max(pause, 300*time.Microsecond), 20*time.Millisecond))
	}
}

func (g *governor) wrote(n int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.promised = max(0, g.promised-int64(n))
}

// look updates the limit once in a round trip; g.mu is held.
func (g *governor) look(s lineState, waiting int64) {
	now := time.Now()
	round := max(g.last.minRTT, 10*time.Millisecond)
	passed := now.Sub(g.lastAt)
	if passed < round {
		return
	}
	old := g.last
	g.last, g.lastAt = s, now
	if g.away.After(now) {
		g.judged = s
		return
	}
	if sent := s.packets - g.judged.packets; sent > governorJudge {
		if g.full && float64(s.repeated-g.judged.repeated) > governorLossy*float64(sent) {
			g.away = now.Add(governorLeaves)
		}
		g.judged = s
	}
	if old.minRTT == 0 || passed > 4*round { // too long ago to tell a speed
		return
	}
	rate := float64(s.delivered-old.delivered) / passed.Seconds()
	busy := g.limit > 0 && waiting > g.limit*3/4 // or the application had nothing to say
	if !busy && rate <= g.best {
		return
	}
	g.rates = append(g.rates, rate)
	if len(g.rates) > governorRounds {
		g.rates = g.rates[1:]
	}
	before := g.best
	g.best = 0
	for _, r := range g.rates {
		g.best = max(g.best, r)
	}
	grown := g.best > before*1.1
	if !g.full && busy {
		if g.best > before*1.2 {
			g.grows = 0
		} else if g.grows++; g.grows >= 3 {
			g.full = true
		}
	}
	holds := g.holds(s.minRTT)
	switch {
	case !g.full:
		g.limit = max(g.limit, int64(governorStart*holds), governorFirst)
	case grown:
		g.limit = int64(governorGrow * holds)
	default:
		g.limit = int64(governorSteady*holds) + int64(g.piece())
	}
}

// learn tells the governor what another connection has found out about the line, so that it
// does not have to fill the queue once to find it.
func (g *governor) learn(speed float64, minRTT time.Duration) {
	if speed <= 0 || minRTT <= 0 {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.best > 0 {
		return // it knows better
	}
	g.best, g.rates, g.full = speed, []float64{speed}, true
	g.limit = int64(governorSteady*g.holds(minRTT)) + int64(g.piece())
}

// holds is how much of the best speed is on its way at a time. Between machines that are
// close to each other that is next to nothing, and it would take more care than it is worth
// not to have a short queue.
func (g *governor) holds(minRTT time.Duration) float64 {
	return g.best * max(minRTT, governorNear).Seconds()
}

// piece is how much should be written at once: a lot saves work, but on a slow line it
// stands in the way of others for long. g.mu is held.
func (g *governor) piece() int {
	frames := int(g.best*governorPiece.Seconds()) / sentData // full ones, no crumbs
	return min(max(frames, 1), atOnce) * sentData
}

func (g *governor) atOnce() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.full {
		return atOnce * sentData
	}
	return g.piece()
}

// speedLives is for how long it is worth to remember a speed.
const speedLives = 10 * time.Second

// speed returns what the line has carried lately, in bytes per second.
func (g *governor) speed() float64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.full || time.Since(g.lastAt) > speedLives {
		return 0
	}
	return g.best
}
