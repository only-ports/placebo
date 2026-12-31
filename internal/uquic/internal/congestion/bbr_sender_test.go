package congestion

import (
	"container/heap"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"github.com/only-ports/placebo/internal/uquic/internal/monotime"
	"github.com/only-ports/placebo/internal/uquic/internal/protocol"
	"github.com/only-ports/placebo/internal/uquic/internal/utils"
)

// line is a bottleneck with a queue between a sender and a receiver.
type line struct {
	rate  float64 // bytes per second
	delay time.Duration
	queue int // packets
	loss  float64
	chunk protocol.ByteCount // that the application has ready at once, 0 means no end
	pause time.Duration      // before the next one
	quiet time.Duration      // little to send for so long at first
	pages bool               // not that little: pages
	seed  uint64
	spare protocol.ByteCount // not a queue, but a guard that drops what goes over the rate for longer than this
	acks  int                // packets before an acknowledgement, 2 by default
	clump int                // so many packets in a row are lost together, 1 by default
}

type simEvent struct {
	at time.Duration
	do func()
	n  int
}

type simEvents []simEvent

func (e simEvents) Len() int { return len(e) }
func (e simEvents) Less(i, j int) bool {
	return e[i].at < e[j].at || e[i].at == e[j].at && e[i].n < e[j].n
}
func (e simEvents) Swap(i, j int) { e[i], e[j] = e[j], e[i] }
func (e *simEvents) Push(x any)   { *e = append(*e, x.(simEvent)) }
func (e *simEvents) Pop() any     { o := *e; x := o[len(o)-1]; *e = o[:len(o)-1]; return x }

type simResult struct {
	share  float64       // of the line that was used after the first seconds
	queued time.Duration // that 95% of packets waited at most
	lost   float64       // of what was sent after the first seconds
	first  time.Duration // until 1 MB has arrived
	more   time.Duration // until 16 MB have

	limited bool
}

const simPacket = protocol.ByteCount(1400)

// simulate sends through the line and returns what came of it.
func simulate(l line, last time.Duration) simResult {
	rnd := rand.New(rand.NewPCG(l.seed, 2))
	rtt := &utils.RTTStats{}
	s := NewBBRSender(rtt, simPacket)
	start := monotime.Now()
	var now time.Duration
	at := func() monotime.Time { return start.Add(now) }
	var events simEvents
	count := 0
	after := func(d time.Duration, do func()) {
		count++
		heap.Push(&events, simEvent{now + max(d, 0), do, count})
	}
	type onWay struct {
		pn protocol.PacketNumber
		at time.Duration
	}
	var sent []onWay
	var after3, passed3 int
	tokens, tokensAt := float64(l.spare), time.Duration(0)
	var inFlight, ready, arrived, counted protocol.ByteCount
	var free time.Duration // when the bottleneck has sent all that waits
	var waits []time.Duration
	var pn protocol.PacketNumber
	var unacked []protocol.PacketNumber
	var first, more time.Duration
	warm := l.quiet + 3*time.Second
	fresh := func() (protocol.ByteCount, time.Duration) { // what the application has next, and when
		switch {
		case now < l.quiet && l.pages:
			return protocol.ByteCount(1+rnd.IntN(60)) * simPacket, time.Duration(20+rnd.IntN(100)) * time.Millisecond
		case now < l.quiet:
			return simPacket, 90 * time.Millisecond // alone on the line
		case l.chunk == 0:
			return 1 << 50, 0
		}
		return l.chunk, l.pause
	}
	ready, _ = fresh()
	badClump, clumpLost := protocol.PacketNumber(-1), false
	lose := func(n protocol.PacketNumber) bool {
		if c := n / protocol.PacketNumber(max(l.clump, 1)); c != badClump {
			badClump, clumpLost = c, rnd.Float64() < l.loss
		}
		return clumpLost
	}
	var send func()
	acked := func(list []protocol.PacketNumber) {
		largest := list[len(list)-1]
		prior := inFlight
		var got []onWay
		sent = slices.DeleteFunc(sent, func(p onWay) bool {
			if slices.Contains(list, p.pn) {
				got = append(got, p)
				return true
			}
			return false
		})
		if len(got) == 0 {
			return
		}
		if p := got[len(got)-1]; p.pn == largest {
			rtt.UpdateRTT(now-p.at, 0)
		}
		sent = slices.DeleteFunc(sent, func(p onWay) bool {
			if p.pn+3 <= largest || p.pn < largest && now-p.at > rtt.SmoothedRTT()*9/8 {
				inFlight -= simPacket
				s.OnCongestionEvent(p.pn, simPacket, prior)
				return true
			}
			return false
		})
		for _, p := range got {
			s.OnPacketAcked(p.pn, simPacket, prior, at())
			inFlight -= simPacket
		}
		send()
	}
	ack := func() {
		if len(unacked) == 0 {
			return
		}
		list := unacked
		unacked = nil
		if rnd.Float64() >= l.loss {
			after(l.delay, func() { acked(list) })
		}
	}
	receive := func(n protocol.PacketNumber) {
		arrived += simPacket
		if now < l.quiet {
			arrived = 0
		}
		if first == 0 && arrived >= 1<<20 {
			first = now - l.quiet
		}
		if more == 0 && arrived >= 16<<20 {
			more = now - l.quiet
		}
		if now > warm {
			counted += simPacket
		}
		if unacked = append(unacked, n); len(unacked) >= max(l.acks, 2) {
			ack()
		} else {
			after(15*time.Millisecond, func() {
				if len(unacked) > 0 && unacked[0] == n {
					ack()
				}
			})
		}
	}
	timer := 0 // the number of the last one, the others do nothing
	send = func() {
		for {
			if ready < simPacket {
				if a, ok := s.(interface{ OnAppLimited(protocol.ByteCount) }); ok {
					a.OnAppLimited(inFlight)
				}
				return
			}
			if !s.CanSend(inFlight) {
				return
			}
			if !s.HasPacingBudget(at()) {
				timer++
				mine := timer
				after(s.TimeUntilSend(inFlight).Sub(start)-now, func() {
					if mine == timer {
						send()
					}
				})
				return
			}
			if ready -= simPacket; ready < simPacket {
				_, pause := fresh()
				after(pause, func() { more, _ := fresh(); ready += more; send() })
			}
			inFlight += simPacket
			pn++
			n := pn
			sent = append(sent, onWay{n, now})
			s.OnPacketSent(at(), inFlight, n, simPacket, true)
			if now > warm {
				after3++
			}
			if l.spare > 0 {
				tokens = min(float64(l.spare), tokens+(now-tokensAt).Seconds()*l.rate)
				tokensAt = now
				if gone := lose(n); gone || tokens < float64(simPacket) {
					continue
				}
				tokens -= float64(simPacket)
				if now > warm {
					passed3++
				}
				after(l.delay, func() { receive(n) })
				continue
			}
			free = max(free, now)
			wait := free - now
			if gone := lose(n); gone || int(wait.Seconds()*l.rate)/int(simPacket) >= l.queue {
				continue
			}
			if now > warm {
				waits = append(waits, wait)
				passed3++
			}
			free += time.Duration(float64(simPacket) / l.rate * float64(time.Second))
			after(free-now+l.delay, func() { receive(n) })
		}
	}
	send()
	probe := func() {}
	probe = func() { // a timeout that finds the last packets lost
		if len(sent) > 0 && now-sent[len(sent)-1].at > 3*rtt.SmoothedRTT()+100*time.Millisecond {
			for _, p := range sent {
				inFlight -= simPacket
				s.OnCongestionEvent(p.pn, simPacket, inFlight)
			}
			sent = nil
			send()
		}
		after(50*time.Millisecond, probe)
	}
	probe()
	for len(events) > 0 && now < last {
		e := heap.Pop(&events).(simEvent)
		now = e.at
		e.do()
	}
	slices.Sort(waits)
	r := simResult{share: float64(counted) / (last - warm).Seconds() / l.rate, first: first, more: more, lost: 1 - float64(passed3)/float64(max(1, after3)),
		limited: s.(*bbrSender).Limited()}
	if len(waits) > 0 {
		r.queued = waits[len(waits)*95/100]
	}
	return r
}

const mbit = 1e6 / 8

// The start of a transfer must not depend on what was sent before it, or on luck.
func TestBBRStarts(t *testing.T) {
	for _, c := range []struct {
		loss  float64
		clump int
	}{{0.01, 1}, {0.03, 1}, {0.03, 16}} {
		loss := c.loss
		var firsts, mores []time.Duration
		for seed := range uint64(40) {
			r := simulate(line{rate: 100 * mbit, delay: 30 * time.Millisecond, queue: 1000, loss: loss, clump: c.clump, quiet: 5 * time.Second, pages: true, seed: seed}, 9*time.Second)
			firsts, mores = append(firsts, r.first), append(mores, r.more)
		}
		slices.Sort(firsts)
		slices.Sort(mores)
		show := func(d []time.Duration) string {
			return fmt.Sprint(d[len(d)/2].Round(time.Millisecond), ", at worst ", d[len(d)-1].Round(time.Millisecond))
		}
		t.Logf("%.0f%% loss in groups of %d: 1 MB after %s, 16 MB after %s", 100*loss, c.clump, show(firsts), show(mores))
		if firsts[0] == 0 || firsts[len(firsts)-1] > 700*time.Millisecond || mores[0] == 0 || mores[len(mores)-1] > 2500*time.Millisecond {
			t.Error("too slow")
		}
	}
}

// A guard and a bad line both lose packets, but only to the guard it matters how fast they come.
func TestBBRKnowsGuards(t *testing.T) {
	guard := line{rate: 30 * mbit, delay: 15 * time.Millisecond, spare: 60 << 10}
	bad := line{rate: 100 * mbit, delay: 15 * time.Millisecond, queue: 1000}
	for _, c := range []struct {
		line
		loss  float64
		clump int
		want  bool
	}{{guard, 0, 1, true}, {guard, 0.01, 1, true}, {guard, 0.03, 1, true}, {bad, 0, 1, false}, {bad, 0.01, 1, false}, {bad, 0.03, 16, false}, {bad, 0.1, 1, false}} {
		wrong := 0
		for seed := range uint64(20) {
			l := c.line
			l.loss, l.clump, l.seed = c.loss, c.clump, seed
			if simulate(l, 3*time.Second).limited != c.want {
				wrong++
			}
		}
		if wrong > 0 {
			t.Errorf("%.0f%% loss in groups of %d, a guard %v: wrong %d times of 20", 100*c.loss, c.clump, c.want, wrong)
		}
	}
}

// Another connection may get much more from a network than this one ever will.
func TestBBRTrustsItself(t *testing.T) {
	b := NewBBRSender(&utils.RTTStats{}, simPacket).(*bbrSender)
	b.SetLineSpeed(func() float64 { return 300 * mbit })
	if got := b.bandwidth(); got != 300*mbit {
		t.Error("it knows nothing better:", got/mbit)
	}
	b.peak = 30 * mbit
	if got := b.bandwidth(); got > 50*mbit {
		t.Error("it has seen the end of the line:", got/mbit)
	}
}

func TestBBR(t *testing.T) {
	for name, c := range map[string]struct {
		line
		share  float64
		queued time.Duration
	}{
		"no loss":           {line{rate: 100 * mbit, delay: 30 * time.Millisecond, queue: 1000}, 0.9, 30 * time.Millisecond},
		"1% loss":           {line{rate: 100 * mbit, delay: 30 * time.Millisecond, queue: 1000, loss: 0.01}, 0.9, 30 * time.Millisecond},
		"3% loss":           {line{rate: 100 * mbit, delay: 30 * time.Millisecond, queue: 1000, loss: 0.03}, 0.85, 30 * time.Millisecond},
		"small queue":       {line{rate: 100 * mbit, delay: 30 * time.Millisecond, queue: 50}, 0.8, 30 * time.Millisecond},
		"slow":              {line{rate: 5 * mbit, delay: 50 * time.Millisecond, queue: 200}, 0.85, 60 * time.Millisecond},
		"fast and near":     {line{rate: 700 * mbit, delay: 5 * time.Millisecond, queue: 2000}, 0.85, 10 * time.Millisecond},
		"fast and far":      {line{rate: 400 * mbit, delay: 55 * time.Millisecond, queue: 5000}, 0.85, 50 * time.Millisecond},
		"after silence":     {line{rate: 100 * mbit, delay: 30 * time.Millisecond, queue: 1000, quiet: 3 * time.Second}, 0.9, 30 * time.Millisecond},
		"after pages, loss": {line{rate: 100 * mbit, delay: 30 * time.Millisecond, queue: 1000, loss: 0.03, quiet: 3 * time.Second, pages: true}, 0.85, 30 * time.Millisecond},
		"after pages":       {line{rate: 100 * mbit, delay: 30 * time.Millisecond, queue: 1000, quiet: 3 * time.Second, pages: true}, 0.9, 30 * time.Millisecond},
		"guard":             {line{rate: 200 * mbit, delay: 51 * time.Millisecond, spare: 600 << 10}, 0.75, 0},
		"guard, loss":       {line{rate: 200 * mbit, delay: 51 * time.Millisecond, spare: 600 << 10, loss: 0.01}, 0.7, 0},
		"guard, pieces":     {line{rate: 200 * mbit, delay: 51 * time.Millisecond, spare: 600 << 10, chunk: 64 << 10, pause: 200 * time.Microsecond}, 0.7, 0},
		"guard, pages":      {line{rate: 200 * mbit, delay: 51 * time.Millisecond, spare: 600 << 10, chunk: 64 << 10, pause: 500 * time.Microsecond, quiet: 2 * time.Second, pages: true}, 0.7, 0},
		"strict guard":      {line{rate: 50 * mbit, delay: 20 * time.Millisecond, spare: 60 << 10}, 0.7, 0},
		"rare acks":         {line{rate: 100 * mbit, delay: 30 * time.Millisecond, queue: 1000, loss: 0.01, acks: 10}, 0.9, 30 * time.Millisecond},
		"rare acks, fast":   {line{rate: 700 * mbit, delay: 5 * time.Millisecond, queue: 2000, acks: 10}, 0.85, 10 * time.Millisecond},
		"in pieces":         {line{rate: 100 * mbit, delay: 30 * time.Millisecond, queue: 1000, chunk: 64 << 10, pause: 100 * time.Microsecond}, 0.85, 30 * time.Millisecond},
		"in pieces, loss":   {line{rate: 100 * mbit, delay: 30 * time.Millisecond, queue: 1000, loss: 0.01, chunk: 64 << 10, pause: 300 * time.Microsecond}, 0.85, 30 * time.Millisecond},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := simulate(c.line, 10*time.Second)
			t.Logf("%s: %.0f%% of the line, %.1f%% lost, waits %v, 1 MB after %v", name, 100*r.share, 100*r.lost, r.queued.Round(time.Millisecond), r.first.Round(time.Millisecond))
			if r.share < c.share || r.queued > c.queued || r.lost > c.loss+0.04 {
				t.Error("worse than it should be")
			}
		})
	}
}

// One long pause between losses does not make a line calm.
func TestCalm(t *testing.T) {
	rtt := &utils.RTTStats{}
	rtt.UpdateRTT(20*time.Millisecond, 0)
	s := NewBBRSender(rtt, simPacket).(*bbrSender)
	start, pn := monotime.Now(), protocol.PacketNumber(0)
	at := func(d time.Duration, lost bool) {
		s.OnPacketSent(start.Add(d-20*time.Millisecond), simPacket, pn, simPacket, true)
		s.deliveredTime = start.Add(d)
		if lost {
			s.OnCongestionEvent(pn, simPacket, simPacket)
		} else {
			s.OnPacketAcked(pn, simPacket, simPacket, start.Add(d))
		}
		pn++
	}
	want := func(d time.Duration) {
		t.Helper()
		if got := s.Calm(); (got - d).Abs() > 50*time.Millisecond {
			t.Errorf("calm for %v, not %v", got, d)
		}
	}
	want(0)
	at(20*time.Millisecond, false)
	at(6*time.Second, false)
	want(6 * time.Second)
	at(6*time.Second, true)
	at(6005*time.Millisecond, true) // the same loss
	want(0)
	at(10*time.Second, false)
	want(4 * time.Second)
	for _, d := range []time.Duration{11, 12, 13, 14} {
		at(d*time.Second, true)
	}
	at(18*time.Second, false) // four seconds, but it was one a second before
	want(7 * time.Second / 4)
	at(60*time.Second, false)
	want(49 * time.Second / 4)
}

// Pages that ask for the same amount in every round trip do not show the end of the line.
func TestPagesDoNotFillTheLine(t *testing.T) {
	const delay, each = 30 * time.Millisecond, 120 // packets in a round, a third of what 100 Mbit/s take
	rtt := &utils.RTTStats{}
	s := NewBBRSender(rtt, simPacket).(*bbrSender)
	now, pn, inFlight := monotime.Now(), protocol.PacketNumber(0), protocol.ByteCount(0)
	for range 40 {
		first := pn
		for range each {
			if !s.CanSend(inFlight) {
				break
			}
			inFlight += simPacket
			s.OnPacketSent(now, inFlight, pn, simPacket, true)
			pn++
		}
		if pn-first == each {
			s.OnAppLimited(inFlight)
		}
		rtt.UpdateRTT(delay, 0)
		for i := first; i < pn; i++ {
			before := inFlight
			inFlight -= simPacket
			s.OnPacketAcked(i, simPacket, before, now.Add(delay+time.Duration(i-first)*100*time.Microsecond))
		}
		now = now.Add(delay + each*100*time.Microsecond)
	}
	if s.filled {
		t.Errorf("the line is taken for full at %.0f Mbit/s", s.Bandwidth()/mbit)
	}
}
