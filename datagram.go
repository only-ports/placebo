package placebo

import (
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

func (f *frameWriter) writeDatagram(p []byte) (int, error) {
	if len(p) > sentData {
		return 0, syscall.EMSGSIZE
	}
	f.busy.Lock()
	defer f.busy.Unlock()
	if err := f.whole(kindData, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

// datagramWay carries datagrams between a client and a server.
type datagramWay interface {
	writeDatagram([]byte) (int, error)
	readDatagram([]byte) (int, error)
	broken(Reason) error
}

// framedDatagrams go through a stream: nothing is lost, and nothing overtakes.
type framedDatagrams struct {
	*frameWriter
	*frameReader
}

// datagramsOf returns the best way that a pipe has for datagrams.
func datagramsOf(f *flow, p pipe) datagramWay {
	framed := framedDatagrams{&f.out, &f.in}
	if l, ok := p.(interface{ loose() looseDatagrams }); ok {
		return newMixedDatagrams(framed, l.loose())
	}
	return framed
}

const (
	udpIdle    = 2 * time.Minute // a flow without packets is over
	staleAfter = time.Second
	udpBacklog = 256 << 10 // bytes that one direction of a flow may keep waiting
	udpCost    = 128       // what a datagram takes besides its data
)

type datagram struct {
	data []byte
	at   time.Time
}

// backlog holds the datagrams of one direction until the way out takes them.
// After a stall a call needs the present, not the past, so the old ones go first.
type backlog struct {
	mu    sync.Mutex
	items []datagram
	size  int
	err   error         // why there will be no more
	more  chan struct{} // something has changed
}

// collect reads datagrams until the source fails.
func collect(read func([]byte) (int, error), alive func()) *backlog {
	b := &backlog{more: make(chan struct{}, 1)}
	go func() {
		buf := make([]byte, 64<<10)
		for {
			n, err := read(buf)
			switch {
			case err != nil && !onlyLost(err):
				b.close(err)
				return
			case err != nil || n > sentData:
			default:
				alive()
				if !b.put(slices.Clone(buf[:n])) {
					return // or it would take datagrams away from the next reader
				}
			}
		}
	}()
	return b
}

// put returns false if nobody needs datagrams any more.
func (b *backlog) put(data []byte) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.err != nil {
		return false
	}
	b.items = append(b.items, datagram{data, time.Now()})
	b.size += len(data) + udpCost
	for b.size > udpBacklog {
		b.drop()
	}
	b.wake()
	return true
}

// drop forgets the oldest one; b.mu is held.
func (b *backlog) drop() {
	b.size -= len(b.items[0].data) + udpCost
	b.items[0] = datagram{}
	b.items = b.items[1:]
}

func (b *backlog) wake() {
	select {
	case b.more <- struct{}{}:
	default:
	}
}

// close ends the deliveries. What has come before err is still delivered.
func (b *backlog) close(err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.err == nil {
		b.err = err
	}
	b.wake()
}

// next returns the oldest datagram that is not stale. The newest one is never
// stale: a lonely question is worth asking late.
func (b *backlog) next() ([]byte, error) { return b.nextUnless(nil) }

var errStopped = errors.New("nobody needs it any more")

func (b *backlog) nextUnless(stop <-chan struct{}) ([]byte, error) {
	for {
		b.mu.Lock()
		for len(b.items) > 1 && time.Since(b.items[0].at) > staleAfter {
			b.drop()
		}
		if len(b.items) > 0 {
			data := b.items[0].data
			b.drop()
			b.mu.Unlock()
			return data, nil
		}
		err := b.err
		b.mu.Unlock()
		if err != nil {
			return nil, err
		}
		select {
		case <-b.more:
		case <-stop:
			return nil, errStopped
		}
	}
}

// firstDatagrams go to the server together with the request for a flow, which saves a
// round trip on every question to a name server. They may come twice if the request has to
// be repeated, but datagrams do that anyway.
type firstDatagrams struct {
	from *backlog
	kept [][]byte
}

const maxFirst = 4

func (f *firstDatagrams) sendEarly(w *frameWriter, answered <-chan struct{}) bool {
	for _, p := range f.kept {
		if _, err := w.writeDatagram(p); err != nil {
			return false
		}
	}
	for len(f.kept) < maxFirst {
		p, err := f.from.nextUnless(answered)
		if err != nil {
			break
		}
		f.kept = append(f.kept, p)
		if _, err := w.writeDatagram(p); err != nil {
			return false
		}
	}
	return len(f.kept) > 0
}

func (f *firstDatagrams) wasSent() { f.kept = nil }

// deliver sends the datagrams until one of the sides fails and counts them.
func (b *backlog) deliver(write func([]byte) (int, error)) (int, error) {
	for n := 0; ; n++ {
		data, err := b.next()
		if err != nil {
			return n, err
		}
		if _, err := write(data); err != nil && !onlyLost(err) {
			b.close(err)
			return n, err
		}
	}
}

// onlyLost tells an error about one datagram from the end of a socket.
func onlyLost(err error) bool {
	for _, e := range []error{syscall.ECONNREFUSED, syscall.EMSGSIZE, syscall.ENOBUFS, syscall.EPERM} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

// silence calls a function once nothing has happened for a while.
type silence struct {
	mu    sync.Mutex
	timer *time.Timer
	limit time.Duration
	ended bool
}

func onSilence(limit time.Duration, do func()) *silence {
	s := &silence{limit: limit}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.timer = time.AfterFunc(limit, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if !s.ended { // a late datagram may have wound the timer up again after the end
			do()
		}
	})
	return s
}

func (s *silence) broken() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.ended {
		s.timer.Reset(s.limit)
	}
}

// end makes sure that the function is not called any more.
func (s *silence) end() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ended = true
	s.timer.Stop()
}

// relayDatagrams serves a flow on the side of the server until the client leaves or
// both sides fall silent. giveUp must end a write to a client that does not read.
func relayDatagrams(client datagramWay, remote net.Conn, limit time.Duration, giveUp func()) {
	quiet := onSilence(limit, func() { remote.Close(); giveUp() })
	defer quiet.end()
	var broken atomic.Bool
	read := func(p []byte) (int, error) {
		n, err := client.readDatagram(p)
		if err != nil && !errors.Is(err, io.EOF) {
			broken.Store(true)
		}
		return n, err
	}
	go func() {
		defer remote.Close()
		_, _ = collect(read, quiet.broken).deliver(remote.Write)
	}()
	_, _ = collect(remote.Read, quiet.broken).deliver(client.writeDatagram)
	if broken.Load() {
		_ = client.broken(ReasonFailed)
	}
}

// spliceUDP does the same on the side of the client. Datagrams of the application are
// collected before the stream is open, to know how old they are.
func (c *Client) spliceUDP(ctx context.Context, app net.Conn, r request) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	quiet := onSilence(udpIdle, cancel)
	defer quiet.end()
	out := collect(app.Read, quiet.broken)
	defer out.close(net.ErrClosed)
	defer context.AfterFunc(ctx, func() { out.close(ctx.Err()) })()
	s, err := c.open(ctx, r, &firstDatagrams{from: out})
	if err != nil {
		return err
	}
	defer s.Close()
	defer context.AfterFunc(ctx, func() { s.Close() })()
	way := datagramsOf(s.flow, s.pipes[0])
	in := collect(way.readDatagram, quiet.broken)
	go func() {
		_, _ = out.deliver(way.writeDatagram)
		s.Close()
	}()
	answers, err := in.deliver(app.Write)
	out.close(err)
	if answers == 0 && errors.Is(err, io.EOF) {
		return because(ReasonUnreachable, errors.New("no answer"))
	}
	return nil
}
