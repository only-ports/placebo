package placebo

import (
	"sync"
	"time"
)

// governor keeps a big transfer from filling the queues on its way. The kernel lets twice
// as much be on the way as the line holds, so half of it waits in a queue, and with it
// everything else that goes there: a call, a page, a game. The governor measures the line
// and stops writing earlier. That costs no speed as long as the line is full. Where packets
// are lost it limits the speed instead.
type governor struct {
	line kernel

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
	lossy  time.Time // until then the speed is limited instead of what is on the way
	lost   float64   // part of the packets
	cycle  int       // of governorCycle

	restarted time.Time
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

	packets, repeated uint32 // since the start
}

const (
	governorRounds = 10
	governorStart  = 3.0 // times what the line holds, while its speed is not known yet
	governorGrow   = 2.0 // when it has turned out to be faster than thought
	governorSteady = 1.2 // later
	// A kernel that repairs losses all the time lets only as much be on its way as there is
	// already. Held back by a governor that becomes less and less, so on a line that loses
	// packets by itself the governor limits the speed: what is not sent faster than the line
	// takes it does not wait either.
	governorLossy = 0.004 // of the packets
	governorJudge = 300   // packets
	governorKeeps = 30 * time.Second
	governorAgain = 10 * time.Second

	governorIdle  = time.Second
	governorNear  = 3 * time.Millisecond
	governorPiece = 5 * time.Millisecond // of the line, how much is written at once
	governorFirst = 256 << 10            // at least, until the speed is known
)

// governorCycle is what a transfer sends in the rounds on a lossy line, times its speed: a
// little more to see if the line can take it, then less until the queue has gone. The last
// ones do not care about a queue, it may be of somebody else.
var governorCycle = [...]struct{ alone, queued float64 }{{1.25, 1.25}, {0.75, 0.75}, {1, 0.75}, {1, 0.75}, {1, 0.75}, {1, 0.75}, {1, 1}, {1, 1}}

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
		if g.lossy.After(time.Now()) {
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

// begins is called at the start of a big transfer.
//
// Once the kernel believes to know the speed of the line, it looks for more only slowly, a
// quarter in half a second. On a line that loses packets it believes so too early, after
// something short, and what comes then would crawl.
func (g *governor) begins() {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	if now.Sub(g.restarted) < governorAgain {
		return
	}
	s, ok := g.line.look()
	if !ok || s.minRTT < governorNear || s.packets < governorJudge || float64(s.repeated) <= governorLossy*float64(s.packets) {
		return
	}
	g.line.restart()
	g.restarted = now
	g.steer(now, float64(s.repeated)/float64(s.packets))
}

// steer begins to limit the speed; g.mu is held.
func (g *governor) steer(now time.Time, lost float64) {
	g.lossy, g.lost, g.cycle = now.Add(governorKeeps), min(lost, 0.1), 0
	g.best, g.rates, g.full, g.grows = 0, nil, false, 0
	g.line.pace(0)
}

// frees takes the limit away when others than big transfers have something to send.
func (g *governor) frees() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if now := time.Now(); g.lossy.After(now) && now.Sub(g.lastAt) > governorIdle {
		g.lossy = time.Time{}
		g.line.pace(0)
	}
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
	steering := g.lossy.After(now)
	if !steering && !g.lossy.IsZero() {
		g.lossy = time.Time{} // maybe the line has got better
		g.line.pace(0)
	}
	if sent := s.packets - g.judged.packets; sent > governorJudge {
		lost := float64(s.repeated-g.judged.repeated) / float64(sent)
		switch g.judged = s; {
		case steering:
			if g.lost = min(lost, 0.1); lost > governorLossy {
				g.lossy = now.Add(governorKeeps)
			}
		case g.full && lost > governorLossy:
			g.steer(now, lost)
			return
		}
	}
	if old.minRTT == 0 || passed > 4*round { // too long ago to tell a speed
		return
	}
	rate := float64(s.delivered-old.delivered) / passed.Seconds()
	busy := g.limit > 0 && waiting > g.limit*3/4 // or the application had nothing to say
	if steering {
		busy = float64(waiting) > g.holds(s.minRTT)/2
	}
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
	grown, wasFull := g.best > before*1.1, g.full
	if !g.full && busy {
		if g.best > before*1.2 {
			g.grows = 0
		} else if g.grows++; g.grows >= 3 {
			g.full = true
		}
	}
	if steering {
		if g.full && grown {
			g.full, g.grows = false, 0 // it may be much faster
		}
		queued := s.rtt > s.minRTT*9/8+2*time.Millisecond
		if !g.full {
			g.line.pace(0)
			g.cycle = 0 // see at once if the end has really been reached
			return
		}
		if g.cycle == 0 {
			if queued && !wasFull {
				g.cycle++
			}
			g.line.restart() // its own idea of the speed must not stand in the way
		}
		gain := governorCycle[g.cycle].alone
		if queued {
			gain = governorCycle[g.cycle].queued
		}
		g.line.pace(g.best * gain / (1 - g.lost))
		g.cycle = (g.cycle + 1) % len(governorCycle)
		return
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
