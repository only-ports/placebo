package placebo

import (
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// refusing answers every datagram the way a closed port does.
type refusing struct{ left atomic.Int32 }

func (r *refusing) Write(p []byte) (int, error) {
	if r.left.Add(-1) >= 0 {
		return 0, &net.OpError{Err: syscall.ECONNREFUSED}
	}
	return len(p), nil
}

func TestOneRefusalIsNotTheEnd(t *testing.T) {
	r, w := net.Pipe()
	to := &refusing{}
	to.left.Store(2)
	go func() {
		for range 5 {
			_, _ = w.Write([]byte("x"))
		}
		w.Close()
	}()
	if n, err := collect(r.Read, func() {}).deliver(to.Write); n != 5 || !errors.Is(err, io.EOF) {
		t.Error(n, err)
	}
}

// When the way out hangs, the newest datagrams survive and memory stays small.
func TestBacklogKeepsNewest(t *testing.T) {
	b := &backlog{more: make(chan struct{}, 1)}
	for i := range 1000 {
		b.put([]byte(strings.Repeat(string(rune('a'+i%26)), 1000)))
	}
	if b.size > udpBacklog || len(b.items) < 200 {
		t.Errorf("%d datagrams, %d bytes", len(b.items), b.size)
	}
	if last := b.items[len(b.items)-1].data[0]; last != byte('a'+999%26) {
		t.Errorf("the newest was lost, %c is the last", last)
	}
	for i := range b.items {
		b.items[i].at = time.Now().Add(-time.Minute)
	}
	b.close(io.EOF)
	if data, err := b.next(); err != nil || data[0] != byte('a'+999%26) {
		t.Error("the newest one must go out however late", err)
	}
	if _, err := b.next(); !errors.Is(err, io.EOF) {
		t.Error(err)
	}
}

// echoUDP sends every datagram back with a mark in front.
func echoUDP(t *testing.T, mark byte) string {
	t.Helper()
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	go func() {
		buf := make([]byte, 64<<10)
		for {
			n, from, err := c.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = c.WriteTo(append([]byte{mark}, buf[:n]...), from)
		}
	}()
	return c.LocalAddr().String()
}

// stalled is a way out that hangs for a while on the first packet.
type stalled struct {
	once sync.Once
	got  chan string
}

func (s *stalled) Write(p []byte) (int, error) {
	s.once.Do(func() { time.Sleep(staleAfter + 300*time.Millisecond) })
	s.got <- string(p)
	return len(p), nil
}

func TestPumpDropsStale(t *testing.T) {
	r, w := net.Pipe()
	out := &stalled{got: make(chan string, 100)}
	go func() {
		for _, s := range []string{"first", "old", "old"} {
			_, _ = io.WriteString(w, s)
		}
		time.Sleep(staleAfter + 100*time.Millisecond)
		_, _ = io.WriteString(w, "new")
		w.Close()
	}()
	_, _ = collect(r.Read, func() {}).deliver(out.Write)
	close(out.got)
	var got []string
	for s := range out.got {
		got = append(got, s)
	}
	if len(got) != 2 || got[0] != "first" || got[1] != "new" {
		t.Errorf("%q", got)
	}
}

// A client that does not read must not keep the flow for ever.
func TestRelayGivesUp(t *testing.T) {
	near, far := net.Pipe()
	defer near.Close()
	client, reader := net.Pipe()
	defer reader.Close()
	body, up := io.Pipe()
	defer up.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		relayDatagrams(framedDatagrams{framesTo(client), framesFrom(body)}, far, 50*time.Millisecond, func() { client.Close() })
	}()
	_, _ = near.Write([]byte("x"))
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Error("the flow hangs")
	}
}

// The timer of a finished flow must not touch its response any more.
func TestNothingAfterRelay(t *testing.T) {
	var late atomic.Bool
	for range 200 {
		near, far := net.Pipe()
		body, up := io.Pipe()
		go func() { // the client sends until the very end
			for {
				if _, err := up.Write([]byte{0, 1, 0, 0, 'x'}); err != nil {
					return
				}
			}
		}()
		go func() { _, _ = io.Copy(io.Discard, near) }()
		time.AfterFunc(2*time.Millisecond, func() { near.Close() })
		var over atomic.Bool
		relayDatagrams(framedDatagrams{framesTo(io.Discard), framesFrom(body)}, far, 5*time.Millisecond, func() {
			if over.Load() {
				late.Store(true)
			}
		})
		over.Store(true)
		body.Close()
	}
	time.Sleep(50 * time.Millisecond)
	if late.Load() {
		t.Error("the flow gave up after its end")
	}
}

// udpPair is an application that sends datagrams, and the other end of them.
func udpPair(t *testing.T) (app *net.UDPConn, inside net.Conn) {
	t.Helper()
	ln, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.DialUDP("udp", nil, ln.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	addr := c.LocalAddr().(*net.UDPAddr)
	c.Close()
	back := ln.LocalAddr().(*net.UDPAddr)
	ln.Close()
	if app, err = net.DialUDP("udp", addr, back); err != nil {
		t.Fatal(err)
	}
	in, err := net.DialUDP("udp", back, addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { app.Close(); in.Close() })
	_ = app.SetDeadline(time.Now().Add(5 * time.Second))
	return app, in
}

func TestSpliceUDP(t *testing.T) {
	w := newWorld(t, nil)
	app, in := udpPair(t)
	go func() { _ = w.client.Splice(t.Context(), in, "udp", echoUDP(t, 'a')) }()
	buf := make([]byte, 20<<10)
	for _, size := range []int{5, 0, 1400, 8000} {
		if _, err := app.Write(make([]byte, size)); err != nil {
			t.Fatal(err)
		}
		if n, err := app.Read(buf); err != nil || n != size+1 || buf[0] != 'a' {
			t.Errorf("%d bytes came back as %d: %v", size, n, err)
		}
	}
}

// A short outage must not mute a call.
func TestCallSurvivesOutage(t *testing.T) {
	w := newWorld(t, nil)
	app, in := udpPair(t)
	for _, r := range w.paths {
		r.shut.Store(true)
	}
	echo := echoUDP(t, 'a')
	go func() { // what a program does for a flow that still sends
		for t.Context().Err() == nil {
			_ = w.client.Splice(t.Context(), in, "udp", echo)
			time.Sleep(50 * time.Millisecond)
		}
	}()
	go func() {
		for {
			if _, err := app.Write([]byte("sound")); err != nil {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()
	time.Sleep(300 * time.Millisecond)
	for _, r := range w.paths {
		r.shut.Store(false)
	}
	start := time.Now()
	if _, err := app.Read(make([]byte, 100)); err != nil || time.Since(start) > time.Second {
		t.Errorf("silence for %v: %v", time.Since(start), err)
	}
}

// A question goes with the request and does not wait for the answer to that.
func TestFirstDatagramGoesEarly(t *testing.T) {
	w := newWorld(t, nil)
	if err := w.roundTrip(t, echoServer(t), 10); err != nil {
		t.Fatal(err)
	}
	w.paths[0].lag.Store(500) // the answer needs that long
	target, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	app, inside := udpPair(t)
	go func() { _ = w.client.Splice(t.Context(), inside, "udp", target.LocalAddr().String()) }()
	if _, err := app.Write([]byte("who")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 100)
	_ = target.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if n, _, err := target.ReadFrom(b); err != nil || string(b[:n]) != "who" {
		t.Errorf("%q, %v", b[:n], err)
	}
}
