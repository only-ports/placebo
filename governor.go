package placebo

import (
	"sync"
	"time"
)

// governor keeps a big transfer from filling the queues on its way. The kernel lets twice
// as much be on the way as the line holds, so half of it waits in a queue, and with it
// everything else that goes there: a call, a page, a game. The governor measures how fast
// the line is and makes the kernel send at that speed: what is not sent faster than the
// line takes it does not wait. Now and then it tries a little more.
type governor struct {
	line kernel

	mu     sync.Mutex
	last   lineState
	lastAt time.Time
	rates  []float64 // bytes per second, of the last rounds with enough to send
	best   float64
	grows  int  // rounds without growth, while the end has not been found
	full   bool // the end of the line has been found
	cycle  int  // of governorCycle
	late   int  // rounds with a long queue
	told   int  // the speed is from another connection, for so many rounds more

	judged lineState // when losses were looked at last
	lost   float64   // part of the packets
	extra  float64   // times the speed is what the kernel has to be told

	begun time.Time // when it has looked for the speed from the beginning
}

// kernel is a connection as the kernel sees it.
type kernel interface {
	look() (lineState, bool) // false if it does not tell
	restart()                // looks for the speed of the line from the beginning, unless it does already
	pace(speed float64)      // sends no faster, 0 means as fast as it wants
}

type lineState struct {
	waiting   int64  // bytes on the way or to be sent. Those that have arrived behind a lost one do not count
	delivered uint64 // bytes since the start, with them
	minRTT    time.Duration
	rtt       time.Duration // now, smoothed
	busy      time.Duration // since the start, how long there was something to send

	packets, repeated uint32 // since the start
}

const (
	governorRounds = 10
	governorLate   = 3
	governorTries  = 3
	governorExtra  = 1.3
	governorJudge  = 300 // packets, enough to tell how many are lost
	governorAgain  = 10 * time.Second
	governorIdle   = time.Second
	governorNear   = 3 * time.Millisecond // there is no queue worth the trouble between machines so close
	governorPiece  = 5 * time.Millisecond // of the line, how much is written at once
	governorTrust  = 2                    // times the speed that another connection tells
	governorTold   = 12                   // rounds to get up to it
)

// governorCycle is what a transfer sends in one round after the other, times the speed of
// the line: a little more to see if it can take that, then less until the queue has gone.
// The last rounds do not care about a queue, it may be of somebody else.
var governorCycle = [...]struct{ alone, queued float64 }{{1.25, 1.25}, {0.75, 0.75}, {1, 0.75}, {1, 0.75}, {1, 0.75}, {1, 0.75}, {1, 1}, {1, 1}}

const (
	governorDrains = 1 // in the cycle
	governorCruise = 2
	// The kernel has its own idea of the speed, which must not stand in the way when a
	// little more is tried. After a restart it takes two rounds to allow that.
	governorOpens = 6
)

// begins is called at the start of a big transfer.
//
// Once the kernel believes to know the speed of the line, it looks for more only slowly, a
// quarter in half a second. After something short, and most of all where packets are lost,
// it believes so too early, and what comes then would crawl.
func (g *governor) begins() {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	if now.Sub(g.begun) < governorAgain || g.best > 0 && now.Sub(g.lastAt) < governorIdle {
		return
	}
	g.begun = now
	g.best, g.rates, g.full, g.grows, g.extra = 0, nil, false, 0, 1
	g.line.pace(0)
	g.line.restart()
}

// learn tells the governor what another connection has found out about the line, so that it
// does not have to fill the queue once to find it. The other one may have been held down, so
// this one begins faster than that: if the line takes it, there is no limit any more.
func (g *governor) learn(speed float64, minRTT time.Duration) {
	if speed <= 0 || minRTT < governorNear {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.best > 0 {
		return // it knows better
	}
	g.begun, g.lastAt = time.Now(), time.Now()
	g.best, g.rates, g.full, g.cycle, g.extra = speed, []float64{speed}, true, governorCruise, 1
	g.told = governorTold
	g.line.pace(governorTrust * speed)
}

// others takes the limit away when others than big transfers have something to send.
func (g *governor) others() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.best > 0 && time.Since(g.lastAt) > governorIdle {
		g.best, g.begun = 0, time.Time{}
		g.line.pace(0)
	}
}

// pass is called before a big transfer writes and adjusts the speed once in a round trip.
func (g *governor) pass() {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	round := max(g.last.minRTT, 10*time.Millisecond)
	passed := now.Sub(g.lastAt)
	if passed < round {
		return
	}
	s, ok := g.line.look()
	if !ok || s.minRTT < governorNear {
		return
	}
	old := g.last
	g.last, g.lastAt = s, now
	if sent := s.packets - g.judged.packets; sent > governorJudge {
		g.lost = min(float64(s.repeated-g.judged.repeated)/float64(sent), 0.1)
		g.judged = s
	}
	// After a long time the speed is only known if there was something to send all along. On a slow line it always takes so
	// long, and so it does when the limit has been set too low by mistake: it has to rise again.
	if old.minRTT == 0 || passed > 4*round && s.busy-old.busy < passed*3/4 {
		return
	}
	rate := float64(s.delivered-old.delivered) / passed.Seconds()
	busy := float64(s.waiting) > g.best*s.minRTT.Seconds()/2 // or the application had nothing to say
	if !busy && rate <= g.best {
		return
	}
	before := g.best
	if s.rtt < s.minRTT*3/2+4*time.Millisecond {
		g.late = 0
	} else if g.late++; g.late >= governorLate { // the line has become slower
		g.rates = g.rates[max(0, len(g.rates)-1):]
	}
	g.note(rate)
	queued := s.rtt > s.minRTT*9/8+2*time.Millisecond
	switch {
	case !g.full && queued:
		g.full, g.cycle = true, governorDrains
	case !g.full && g.best > before*1.2:
		g.grows = 0
		return
	case !g.full:
		if g.grows++; g.grows%governorTries != 0 {
			return
		}
		if g.grows < governorTries*governorTries { // without a queue this may be the kernel and not the line
			g.line.restart()
			return
		}
		g.full, g.cycle = true, governorCruise
	case g.best > before*1.1: // the line can take more, maybe much more
		g.full, g.grows = false, 0
		g.line.pace(0)
		g.line.restart()
		return
	}
	if g.told > 0 {
		if g.told--; rate < g.best*0.85 && !queued {
			return // it still gets up to speed
		}
		g.told, g.cycle = 0, governorDrains // so much and no more
	}
	if g.cycle == 0 && g.late > 0 {
		g.cycle = governorDrains
	}
	if g.cycle == governorOpens {
		g.line.restart()
	}
	// The kernel sends slower than it is told, on a fast line much slower. A little does not
	// matter, it keeps the queue away.
	switch even := g.cycle > governorCruise+2 || g.cycle == 0; {
	case queued:
		g.extra = max(1, g.extra*0.97)
	case even && rate < g.best*0.96:
		g.extra = min(governorExtra, g.extra*(1+(g.best*0.97/rate-1)/2))
	}
	gain := governorCycle[g.cycle].alone
	if g.late >= governorLate {
		gain = governorCycle[governorDrains].queued
	} else if queued {
		gain = governorCycle[g.cycle].queued
	}
	g.line.pace(g.best * gain * g.extra / (1 - g.lost))
	g.cycle = (g.cycle + 1) % len(governorCycle)
}

// note adds the speed of a round.
func (g *governor) note(rate float64) {
	g.rates = append(g.rates, rate)
	if len(g.rates) > governorRounds {
		g.rates = g.rates[1:]
	}
	g.best = 0
	for _, r := range g.rates {
		g.best = max(g.best, r)
	}
}

// atOnce is how much should be written at once: a lot saves work, but on a slow line it
// stands in the way of others for long.
func (g *governor) atOnce() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.full {
		return atOnce * sentData
	}
	frames := int(g.best*governorPiece.Seconds()) / sentData // full ones, no crumbs
	return min(max(frames, 1), atOnce) * sentData
}

func (g *governor) roundTrip() time.Duration {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.last.minRTT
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
