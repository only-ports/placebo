package congestion

import (
	"math/rand/v2"
	"time"

	"github.com/only-ports/placebo/internal/uquic/internal/monotime"
	"github.com/only-ports/placebo/internal/uquic/internal/protocol"
	"github.com/only-ports/placebo/internal/uquic/internal/utils"
)

// bbrSender follows BBR (draft-cardwell-iccrg-bbr-congestion-control, version 1) with
// two changes from its later versions: the start ends early when much is lost, and the
// window in a steady state is smaller, because a queue is what a call next to a
// transfer feels.
type bbrSender struct {
	rtt *utils.RTTStats
	mss protocol.ByteCount

	state      bbrState
	pacingGain float64
	cwndGain   float64
	cwnd       protocol.ByteCount

	// Delivery rate: what was acknowledged since a packet was sent.
	delivered     protocol.ByteCount
	deliveredTime monotime.Time
	firstSent     monotime.Time // of the current sampling interval
	appLimited    protocol.ByteCount
	inFlight      protocol.ByteCount
	sent          packetRing

	bw         maxFilter      // bytes per second over the last rounds
	known      func() float64 // the speed of the line if somebody else knows it, may be nil
	busy       int            // rounds in a row that were filled
	round      int64
	roundEnd   protocol.ByteCount // the round is over when a packet sent after it is acknowledged
	roundStart bool

	minRTT      time.Duration
	minRTTAt    monotime.Time
	probeDoneAt monotime.Time
	probeRound  bool

	peak        float64 // the most this connection has got of a full line
	fullBW      float64
	fullBWCount int
	filled      bool
	ceiling     float64 // bytes per second, 0 if there is none
	ceilingAt   int64   // the round when it was set or raised
	ceilingStep float64
	judged      struct { // since the ceiling was looked at last
		lost, got protocol.ByteCount
		passed    time.Duration
	}
	roundAt monotime.Time
	careful int64 // no fast start before this round, one has overfilled the line

	cycle   int
	cycleAt monotime.Time

	lineLost, lineAll protocol.ByteCount // without rounds that have overfilled a queue
	walls             int                // judgements that have found most of it lost: the sender has run into a limit

	begun  monotime.Time
	lostAt [bbrCalmLosses]monotime.Time // the last times when packets were lost, the newest first

	roundRTT    time.Duration // the smallest
	drops       int           // rounds in a row that have lost a lot
	lostInRound protocol.ByteCount
	ackInRound  protocol.ByteCount

	budget     protocol.ByteCount
	budgetTime monotime.Time

	// Bytes acknowledged beyond what the bandwidth explains: receivers and radio
	// links send acknowledgements in lumps.
	extraFrom  monotime.Time
	extraAcked protocol.ByteCount
	extra      maxFilter
}

type bbrState int

const (
	bbrStartup bbrState = iota
	bbrDrain
	bbrProbeBW
	bbrProbeRTT
)

const (
	bbrHighGain      = 2.885
	bbrCwndGain      = 2.0
	bbrSteadyGain    = 1.5
	bbrInitialWindow = 32
	bbrMinWindow     = 4
	bbrAtOnce        = 128  // packets, about what a page needs
	bbrEvenGain      = 1.75 // more is not needed to double in every round
	bbrAcked         = 24   // packets at least: browsers acknowledge ten at once, or after 25 ms
	bbrMinRTTWindow  = 10 * time.Second
	bbrProbeRTTTime  = 200 * time.Millisecond
	bbrJudgeLoss     = 100  // packets in a round at least, to judge by those that were lost
	bbrShort         = 4    // rounds
	bbrTrust         = 1.5  // times what it has seen itself
	bbrJudgeLine     = 1000 // packets
	bbrStartupQueue  = 4 * time.Millisecond
	bbrStartupLoss   = 0.1 // of a round: the queue has overflown, this is no random loss

	bbrGuardLoss   = 0.25
	bbrGuardRounds = 3
	bbrCareful     = 50 // rounds

	bbrTooMuch       = 0.08 // lost in a round: more than a bad line loses by itself
	bbrJudgeCeiling  = 400  // packets at least
	bbrCeilingCut    = 0.85 // at most at once
	bbrCeilingRounds = 3
	bbrCeilingStep   = 0.02
	bbrWalls         = 2 // one may be a moment without a network
	bbrCalmLosses    = 4
)

var bbrCycle = [...]float64{1.25, 0.75, 1, 1, 1, 1, 1, 1}

// NewBBRSender makes a BBR sender.
func NewBBRSender(rtt *utils.RTTStats, mss protocol.ByteCount) SendAlgorithmWithDebugInfos {
	return &bbrSender{rtt: rtt, mss: mss, pacingGain: bbrHighGain, cwndGain: bbrHighGain,
		cwnd: bbrInitialWindow * mss, bw: maxFilter{window: 10}, extra: maxFilter{window: 10}}
}

// bandwidth is what the line can do, not only what this connection has got of it.
func (b *bbrSender) bandwidth() float64 {
	own := b.bw.get()
	if b.ceiling > 0 {
		own = min(own, b.ceiling)
	}
	// Something short may use the whole line. Who has more to send has to share it with
	// the other connection, and finds out how much there is for both.
	if known := b.known; known != nil && b.busy < bbrShort {
		speed := known()
		if b.peak > 0 { // a network may give less to one of them, and what this one has seen itself is certain
			speed = min(speed, bbrTrust*b.peak)
		}
		return max(own, speed)
	}
	return own
}

// Bandwidth is what this connection has got of the line lately, in bytes per second.
func (b *bbrSender) Bandwidth() float64 { return b.bw.get() }

// LineLoss is the part of bytes that the line loses by itself, 0 if too few were sent to
// tell.
func (b *bbrSender) LineLoss() float64 {
	if b.lineAll < bbrJudgeLine*b.mss {
		return 0
	}
	return float64(b.lineLost) / float64(b.lineAll)
}

// Limited tells that something on the way drops what is above a limit. Whoever starts fast runs into it like into a wall and
// loses a large part, and then only little. A bad line loses about the same at any speed.
func (b *bbrSender) Limited() bool { return b.walls >= bbrWalls && b.LineLoss() < bbrGuardLoss/2 }

// Calm is how long the line goes without a loss: since the last one, and between the last few on average. One long pause
// may be luck, and a transfer that goes on for minutes meets it sooner or later.
func (b *bbrSender) Calm() time.Duration {
	calm := b.deliveredTime.Sub(b.begun)
	for i, at := range b.lostAt {
		if at.IsZero() {
			break
		}
		calm = min(calm, b.deliveredTime.Sub(at)/time.Duration(i+1))
	}
	return max(calm, 0)
}

// noteLoss remembers when it was. What is lost within a round trip is one loss.
func (b *bbrSender) noteLoss(now monotime.Time) {
	if last := b.lostAt[0]; last.IsZero() || now.Sub(last) > b.rtt.SmoothedRTT() {
		copy(b.lostAt[1:], b.lostAt[:])
	}
	b.lostAt[0] = now
}

// SetLineSpeed gives the sender a source of knowledge about the line, in bytes per second.
func (b *bbrSender) SetLineSpeed(known func() float64) { b.known = known }

// pacingRate is in bytes per second.
func (b *bbrSender) pacingRate() float64 {
	bw := b.bandwidth()
	if bw == 0 {
		rtt := b.rtt.SmoothedRTT()
		if rtt == 0 {
			rtt = 100 * time.Millisecond
		}
		bw = float64(b.cwnd) / rtt.Seconds()
	}
	gain := b.pacingGain
	if b.ceiling > 0 && b.state == bbrProbeBW && gain > 1 {
		gain = 1 // the ceiling rises by itself
	}
	if b.state == bbrProbeBW && gain == 1 {
		gain = 0.99 // a queue that has formed goes away with time
	}
	rate := gain * bw
	if !b.filled && b.minRTT > 0 {
		// So far it is only known what the application had to send. A page after some
		// small things must not crawl because of that, the window is limit enough. But a large
		// window at once is more than the socket of a receiver has room for.
		gain := bbrHighGain
		if b.cwnd > bbrAtOnce*b.mss {
			gain = bbrEvenGain
		}
		rate = max(rate, gain*float64(b.cwnd)/b.minRTT.Seconds())
	}
	return rate
}

func (b *bbrSender) burst() protocol.ByteCount {
	return max(10*b.mss, protocol.ByteCount(b.pacingRate()*0.002))
}

func (b *bbrSender) available(now monotime.Time) protocol.ByteCount {
	if b.budgetTime.IsZero() {
		return b.burst()
	}
	d := now.Sub(b.budgetTime)
	if d < 0 {
		d = 0
	}
	return min(b.burst(), b.budget+protocol.ByteCount(b.pacingRate()*d.Seconds()))
}

func (b *bbrSender) HasPacingBudget(now monotime.Time) bool { return b.available(now) >= b.mss }

func (b *bbrSender) TimeUntilSend(protocol.ByteCount) monotime.Time {
	if b.budget >= b.mss {
		return 0
	}
	// Several packets at once cost much less than one at a time.
	want := min(4*b.mss, b.burst())
	d := time.Duration(float64(want-b.budget) / b.pacingRate() * float64(time.Second))
	return b.budgetTime.Add(max(protocol.MinPacingDelay, d))
}

func (b *bbrSender) CanSend(inFlight protocol.ByteCount) bool { return inFlight < b.cwnd }

func (b *bbrSender) OnPacketSent(now monotime.Time, inFlight protocol.ByteCount, pn protocol.PacketNumber, size protocol.ByteCount, counted bool) {
	left := b.available(now)
	b.budget, b.budgetTime = max(0, left-size), now
	if !counted {
		return
	}
	if b.begun.IsZero() {
		b.begun = now
	}
	if inFlight <= size { // nothing was on the way: a new interval
		b.firstSent, b.deliveredTime = now, now
		b.extraFrom = 0
	}
	b.inFlight = inFlight
	b.sent.put(pn, sentPacket{pn: pn, size: size, at: now, delivered: b.delivered, deliveredTime: b.deliveredTime,
		firstSent: b.firstSent, limited: b.appLimited > 0 && b.delivered <= b.appLimited})
}

// OnAppLimited tells that there is nothing to send though the window allows it: such
// samples say less than the line can do. A short pause while the line is full does not
// count: an application that writes piece by piece makes one after every piece.
func (b *bbrSender) OnAppLimited(inFlight protocol.ByteCount) {
	if b.state != bbrProbeRTT && b.minRTT > 0 && b.bandwidth() > 0 && inFlight >= b.target(0.75) {
		// As long as the end of the line is not known, what looks like a full line may be all that a page had to send.
		if b.filled || inFlight >= b.cwnd*3/4 {
			return
		}
	}
	b.appLimited = max(1, b.delivered+inFlight)
}

func (b *bbrSender) OnPacketAcked(pn protocol.PacketNumber, size, _ protocol.ByteCount, now monotime.Time) {
	b.inFlight = max(0, b.inFlight-size)
	b.delivered += size
	b.deliveredTime = now
	b.ackInRound += size
	p, ok := b.sent.take(pn)
	if !ok {
		return
	}
	if p.delivered >= b.roundEnd {
		b.endRound(p.limited, now)
	}
	b.updateRTT(now)
	b.sample(p, now)
	b.aggregate(size, now)
	b.step(now)
	b.updateWindow(size)
}

// endRound is called once in a round trip. With limited the application had too little to
// send in it, which says nothing about the line.
func (b *bbrSender) endRound(limited bool, now monotime.Time) {
	passed := now.Sub(b.roundAt)
	b.roundAt = now
	got := b.ackInRound
	all := b.lostInRound + b.ackInRound
	lost := float64(b.lostInRound) / float64(max(1, all))
	if all < bbrJudgeLoss*b.mss { // one of a few is no sign of anything
		lost = 0
	}
	if lost < bbrStartupLoss { // or the queue was too short, which says nothing about the line
		b.lineLost += b.lostInRound
		b.lineAll += all
	}
	b.lostInRound, b.ackInRound = 0, 0
	waited := b.roundRTT - b.minRTT // everything in this round
	b.roundRTT = 0
	b.roundEnd = b.delivered
	b.round++
	if limited {
		b.busy = 0
	} else {
		b.busy++
	}
	if b.filled && b.busy >= bbrShort {
		b.peak = max(b.peak, b.bw.get())
	}
	// A bad line may lose that many in a round by chance, it often takes several neighbours
	// at once. A guard takes them in one round after the other, or a large part of very many.
	if lost > bbrStartupLoss {
		b.drops++
	} else if all >= bbrJudgeLoss*b.mss {
		b.drops = 0
	}
	tooMuch := lost > bbrGuardLoss && all >= bbrJudgeCeiling*b.mss || lost > bbrStartupLoss && all >= bbrJudgeLine*b.mss || b.drops >= bbrGuardRounds
	if tooMuch {
		// Something drops what is too much. More of it would only be dropped too.
		b.filled, b.fullBW = true, max(b.fullBW, b.bw.get())
		b.careful = b.round + bbrCareful
	}
	if limited { // and says nothing about the line, but a lot was lost if it was much
		b.judged.lost, b.judged.got, b.judged.passed = 0, 0, 0
	}
	b.judged.lost += all - got
	b.judged.got += got
	b.judged.passed += passed
	if j := b.judged; j.lost+j.got >= bbrJudgeCeiling*b.mss { // on a slow line that takes several rounds
		part := float64(j.lost) / float64(j.lost+j.got)
		b.adjustCeiling(part, float64(j.got)/max(j.passed.Seconds(), 1e-3))
		if part > bbrGuardLoss {
			b.walls++
		}
		b.judged.lost, b.judged.got, b.judged.passed = 0, 0, 0
	}
	if tooMuch {
		return
	}
	if b.state == bbrProbeBW && !limited && b.ceiling == 0 && b.round >= b.careful {
		// The line was taken for full by mistake or has got faster: it does not give more
		// and more when asked for a little more. Look for the end of it quickly.
		if bw := b.bw.get(); b.fullBW > 0 && bw >= b.fullBW*1.25 {
			b.filled, b.fullBW, b.fullBWCount = false, bw, 0
			b.state, b.pacingGain, b.cwndGain = bbrStartup, bbrHighGain, bbrHighGain
		}
		return
	}
	if limited {
		b.fullBWCount = 0 // only a transfer that goes on fills the line, not a few bursts
	}
	if b.filled || b.state != bbrStartup || limited {
		return
	}
	if bw := b.bw.get(); waited > b.minRTT/4+bbrStartupQueue {
		b.filled, b.fullBW = true, bw // a queue has formed: that is the end of the line
	} else if bw >= b.fullBW*1.25 {
		b.fullBW, b.fullBWCount = bw, 0
	} else if b.fullBWCount++; b.fullBWCount >= 3 {
		b.filled = true
	}
}

// adjustCeiling keeps the speed below what makes the line drop packets. Some networks let
// short bursts through at any speed and drop all that is above a limit for longer: without
// a queue there is nothing else to notice it by.
func (b *bbrSender) adjustCeiling(lost, got float64) {
	switch {
	case lost > max(bbrTooMuch, 3*b.LineLoss()):
		b.ceiling, b.ceilingAt = max(got, bbrCeilingCut*b.bandwidth()), b.round
		b.ceilingStep = bbrCeilingStep
	case b.ceiling > 0 && b.round-b.ceilingAt >= bbrCeilingRounds:
		b.ceilingAt = b.round
		b.ceiling *= 1 + b.ceilingStep
		b.ceilingStep *= 1.5 // nothing was lost, so the limit may be far away
		if b.ceiling > 2*b.bw.get() {
			b.ceiling = 0 // it is not needed any more
		}
	}
}

func (b *bbrSender) sample(p sentPacket, now monotime.Time) {
	b.firstSent = p.at
	sending, acking := p.at.Sub(p.firstSent), now.Sub(p.deliveredTime)
	d := max(sending, acking)
	if d <= 0 || b.minRTT > 0 && d < b.minRTT/2 {
		return
	}
	bw := float64(b.delivered-p.delivered) / d.Seconds()
	// A few bursts do not show that the line has become slower.
	if !p.limited && b.busy >= bbrShort || bw > b.bw.get() {
		b.bw.add(b.round, bw)
	}
}

func (b *bbrSender) aggregate(size protocol.ByteCount, now monotime.Time) {
	if b.extraFrom.IsZero() {
		b.extraFrom, b.extraAcked = now, 0
	}
	expected := protocol.ByteCount(b.bandwidth() * now.Sub(b.extraFrom).Seconds())
	if b.extraAcked <= expected {
		b.extraFrom, b.extraAcked, expected = now, 0, 0
	}
	b.extraAcked += size
	b.extra.add(b.round, float64(b.extraAcked-expected))
}

func (b *bbrSender) updateRTT(now monotime.Time) {
	latest := b.rtt.LatestRTT()
	if b.roundRTT == 0 || latest < b.roundRTT {
		b.roundRTT = latest
	}
	expired := !b.minRTTAt.IsZero() && now.Sub(b.minRTTAt) > bbrMinRTTWindow
	if latest > 0 && (b.minRTT == 0 || latest <= b.minRTT || expired) {
		b.minRTT, b.minRTTAt = latest, now
	}
	if expired && b.state != bbrProbeRTT && b.filled && b.inFlight > b.target(0.75) {
		b.state, b.pacingGain, b.probeDoneAt = bbrProbeRTT, 1, 0
	}
}

// bdp is what fits into the line without a queue.
func (b *bbrSender) bdp() float64 { return b.bandwidth() * b.minRTT.Seconds() }

func (b *bbrSender) target(gain float64) protocol.ByteCount {
	if b.minRTT == 0 || b.bandwidth() == 0 {
		return bbrInitialWindow * b.mss
	}
	return max(bbrMinWindow*b.mss, protocol.ByteCount(gain*b.bdp())+3*b.mss)
}

func (b *bbrSender) step(now monotime.Time) {
	switch b.state {
	case bbrStartup:
		if b.filled {
			b.state, b.pacingGain, b.cwndGain = bbrDrain, 1/bbrHighGain, bbrCwndGain
		}
	case bbrDrain:
		if b.inFlight <= b.target(1) {
			b.enterProbeBW(now)
		}
	case bbrProbeBW:
		d := now.Sub(b.cycleAt)
		next := d > b.minRTT
		switch gain := bbrCycle[b.cycle]; {
		case gain > 1:
			next = next && (b.lostInRound > 0 || b.inFlight >= b.target(gain))
			next = next || d > 3*b.minRTT
		case gain < 1:
			next = next || b.inFlight <= b.target(1)
		}
		if next {
			b.cycle, b.cycleAt = (b.cycle+1)%len(bbrCycle), now
			b.pacingGain = bbrCycle[b.cycle]
		}
	case bbrProbeRTT:
		b.OnAppLimited(b.inFlight)
		switch {
		case b.probeDoneAt.IsZero():
			if b.inFlight <= b.target(0.5) {
				b.probeDoneAt = now.Add(bbrProbeRTTTime)
			}
		case now.After(b.probeDoneAt):
			b.minRTTAt = now
			b.enterProbeBW(now)
		}
	}
}

func (b *bbrSender) enterProbeBW(now monotime.Time) {
	b.state, b.cwndGain = bbrProbeBW, bbrSteadyGain
	b.cycle, b.cycleAt = 2+rand.IntN(len(bbrCycle)-2), now
	b.pacingGain = bbrCycle[b.cycle]
}

func (b *bbrSender) updateWindow(acked protocol.ByteCount) {
	want := max(b.target(b.cwndGain), bbrAcked*b.mss)
	if b.filled {
		want += min(protocol.ByteCount(b.extra.get()), b.target(0.5))
		b.cwnd = min(b.cwnd+acked, want)
	} else if b.cwnd < want || b.delivered < bbrInitialWindow*b.mss {
		b.cwnd += acked
	}
	if b.state == bbrProbeRTT {
		b.cwnd = min(b.cwnd, b.target(0.5))
	}
	b.cwnd = min(max(b.cwnd, bbrMinWindow*b.mss), protocol.MaxCongestionWindowPackets*b.mss)
}

func (b *bbrSender) OnCongestionEvent(pn protocol.PacketNumber, lost, _ protocol.ByteCount) {
	b.inFlight = max(0, b.inFlight-lost)
	b.lostInRound += lost
	if lost > 0 {
		b.noteLoss(b.deliveredTime) // losses are noticed when something later arrives
	}
	b.sent.take(pn)
}

// OnSpuriousLoss takes back a loss: the packet has only come late.
func (b *bbrSender) OnSpuriousLoss(size protocol.ByteCount) {
	b.delivered += size
	b.ackInRound += size
	if b.lostInRound >= size {
		b.lostInRound -= size
	} else {
		b.lineLost = max(0, b.lineLost-size)
	}
}

func (b *bbrSender) OnRetransmissionTimeout(bool) {}
func (b *bbrSender) MaybeExitSlowStart()          {}

func (b *bbrSender) SetMaxDatagramSize(s protocol.ByteCount) {
	if b.cwnd == bbrInitialWindow*b.mss {
		b.cwnd = bbrInitialWindow * s
	}
	b.mss = s
}

func (b *bbrSender) InSlowStart() bool                       { return b.state == bbrStartup }
func (b *bbrSender) InRecovery() bool                        { return false }
func (b *bbrSender) GetCongestionWindow() protocol.ByteCount { return b.cwnd }

type sentPacket struct {
	pn                protocol.PacketNumber
	size, delivered   protocol.ByteCount
	at, deliveredTime monotime.Time
	firstSent         monotime.Time
	limited           bool
}

// packetRing holds packets on the way by their numbers.
type packetRing struct{ items []sentPacket }

func (r *packetRing) put(pn protocol.PacketNumber, p sentPacket) {
	if len(r.items) == 0 {
		r.items = make([]sentPacket, 256)
		for i := range r.items {
			r.items[i].pn = -1
		}
	}
	for {
		old := &r.items[int(pn)&(len(r.items)-1)]
		if old.pn < 0 || len(r.items) >= 32768 {
			*old = p
			return
		}
		bigger := make([]sentPacket, 2*len(r.items)) // the place is taken by one still on the way
		for i := range bigger {
			bigger[i].pn = -1
		}
		for _, x := range r.items {
			if x.pn >= 0 {
				bigger[int(x.pn)&(len(bigger)-1)] = x
			}
		}
		r.items = bigger
	}
}

func (r *packetRing) take(pn protocol.PacketNumber) (sentPacket, bool) {
	if len(r.items) == 0 {
		return sentPacket{}, false
	}
	p := &r.items[int(pn)&(len(r.items)-1)]
	if p.pn != pn {
		return sentPacket{}, false
	}
	out := *p
	p.pn = -1
	return out, true
}

// maxFilter keeps the largest value of the last rounds.
type maxFilter struct {
	window int64
	items  []maxItem // falling values of growing rounds
}

type maxItem struct {
	round int64
	value float64
}

func (f *maxFilter) add(round int64, value float64) {
	for len(f.items) > 0 && f.items[len(f.items)-1].value <= value {
		f.items = f.items[:len(f.items)-1]
	}
	f.items = append(f.items, maxItem{round, value})
	n := 0
	for f.items[n].round <= round-f.window {
		n++
	}
	f.items = append(f.items[:0], f.items[n:]...)
}

func (f *maxFilter) get() float64 {
	if len(f.items) == 0 {
		return 0
	}
	return f.items[0].value
}
