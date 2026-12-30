package placebo

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http2/hpack"
)

// fed is a connection with something to read and nobody who listens.
type fed struct {
	net.Conn
	r io.Reader
}

func (c fed) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c fed) Write(p []byte) (int, error) { return len(p), nil }
func (c fed) Close() error                { return nil }

func newFed(data []byte, client bool) *h2Conn {
	c := fed{r: bytes.NewReader(data)}
	h := newH2Conn(c, &batchConn{Conn: c}, client, serverWindows)
	h.accept = func(s *h2Stream, _ []hpack.HeaderField) {
		go func() {
			_, _ = newFlow(s).in.WriteTo(io.Discard)
			s.cancel()
		}()
	}
	return h
}

// Whatever comes from the network, the reader ends without a panic.
func FuzzH2(f *testing.F) {
	h := newFed(nil, true)
	hello := h.hello()[len(h2Preface):]
	f.Add(hello, false)
	h.enc.WriteField(hpack.HeaderField{Name: ":method", Value: "POST"})
	request := appendH2Frame(hello, h2Headers, h2EndHeaders, 1, h.encb.Bytes())
	request = appendH2Frame(request, h2Data, 0, 1, []byte{0, 2, 0, 0, 'h', 'i'})
	request = appendH2Frame(request, h2Data, h2Padded|h2End, 1, []byte{2, 0, 1, 0, 0, 'x', 0, 0})
	f.Add(request, false)
	f.Add(appendH2Frame(request, h2GoAway, 0, 0, make([]byte, 8)), true)
	f.Fuzz(func(t *testing.T, data []byte, client bool) {
		h := newFed(data, client)
		if client {
			h.mu.Lock()
			s := h.stream(1)
			h.next = 3
			h.mu.Unlock()
			go func() { _, _ = newFlow(s).in.WriteTo(io.Discard) }()
		}
		h.run(nil)
		if !h.over() {
			t.Error("the connection goes on")
		}
	})
}

const mostStreams = 50

// pairH2 is a client and a server that talk through a pipe.
func pairH2(t *testing.T, serve func(*h2Stream)) *h2Conn {
	t.Helper()
	a, b := tcpPair(t)
	server := newH2Conn(b, &batchConn{Conn: b}, false, serverWindows)
	server.most = mostStreams
	server.accept = func(s *h2Stream, _ []hpack.HeaderField) { go serve(s) }
	client := newH2Conn(a, &batchConn{Conn: a}, true, clientWindows)
	if err := client.write(client.hello()); err != nil {
		t.Fatal(err)
	}
	client.send, client.start = serverWindows.conn, serverWindows.stream // the usual server says so
	go func() {
		_, _ = io.ReadFull(b, make([]byte, len(h2Preface)))
		server.run(nil)
	}()
	go client.run(nil)
	t.Cleanup(func() { client.Close(); server.Close() })
	return client
}

// Windows must neither leak nor overflow, whatever happens to streams.
func TestH2WindowsComeBack(t *testing.T) {
	client := pairH2(t, func(s *h2Stream) {
		_ = s.respond([]hpack.HeaderField{{Name: ":status", Value: "200"}}, false)
		f := newFlow(s)
		_, _ = f.out.Write(make([]byte, 300<<10))
		_ = f.CloseWrite()
		_, _ = f.in.WriteTo(io.Discard)
		s.cancel()
	})
	var all sync.WaitGroup
	for i := range 400 { // more than the window of the connection in total
		all.Go(func() {
			s, err := client.open([]hpack.HeaderField{{Name: ":method", Value: "POST"}})
			if err != nil {
				t.Error(err)
				return
			}
			defer s.cancel()
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			if _, err := s.wait(ctx); err != nil {
				t.Error(err)
				return
			}
			f := newFlow(s)
			_, _ = f.out.Write(make([]byte, 100<<10))
			if i%3 == 0 {
				return // in the middle of everything
			}
			_ = f.CloseWrite()
			if n, err := f.in.WriteTo(io.Discard); n != 300<<10 || err != nil {
				t.Errorf("%d bytes, %v", n, err)
			}
		})
		if i%40 == 0 {
			all.Wait()
		}
	}
	all.Wait()
	client.mu.Lock()
	defer client.mu.Unlock()
	if len(client.streams) != 0 {
		t.Errorf("%d streams are left", len(client.streams))
	}
}

// Streams that nobody reads must not stop the others.
func TestH2StalledStreams(t *testing.T) {
	client := pairH2(t, func(s *h2Stream) {
		_ = s.respond([]hpack.HeaderField{{Name: ":status", Value: "200"}}, false)
		_, _ = newFlow(s).out.Write(make([]byte, 20<<20))
	})
	var streams []*h2Stream
	for range 4 {
		s, err := client.open([]hpack.HeaderField{{Name: ":method", Value: "POST"}})
		if err != nil {
			t.Fatal(err)
		}
		defer s.cancel()
		streams = append(streams, s)
	}
	time.Sleep(300 * time.Millisecond) // three of them get full
	done := make(chan int64, 1)
	go func() {
		n, _ := io.CopyN(io.Discard, &newFlow(streams[3]).in, 19<<20)
		done <- n
	}()
	select {
	case n := <-done:
		if n != 19<<20 {
			t.Errorf("%d bytes", n)
		}
	case <-time.After(5 * time.Second):
		t.Error("the stream that is read does not go on")
	}
}

func TestH2TooManyStreams(t *testing.T) {
	client := pairH2(t, func(s *h2Stream) {
		_ = s.respond([]hpack.HeaderField{{Name: ":status", Value: "200"}}, false)
	})
	open := func() (*h2Stream, error) {
		s, err := client.open([]hpack.HeaderField{{Name: ":method", Value: "POST"}})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		_, err = s.wait(ctx)
		return s, err
	}
	var last *h2Stream
	for range mostStreams {
		s, err := open()
		if err != nil {
			t.Fatal(err)
		}
		last = s
	}
	if _, err := open(); err == nil {
		t.Error("one more than allowed")
	}
	last.cancel()
	time.Sleep(100 * time.Millisecond)
	if _, err := open(); err != nil {
		t.Error("there is room again:", err)
	}
}

// What a stream has not delivered before it was cancelled must not look like its end.
func TestH2CancelIsNoEnd(t *testing.T) {
	client := pairH2(t, func(s *h2Stream) {
		_ = s.respond([]hpack.HeaderField{{Name: ":status", Value: "200"}}, false)
		f := newFlow(s)
		_, _ = f.out.Write(make([]byte, 100<<10))
		_ = f.CloseWrite()
	})
	s, err := client.open([]hpack.HeaderField{{Name: ":method", Value: "POST"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	for over := false; !over; time.Sleep(time.Millisecond) {
		client.mu.Lock()
		over = s.ended
		client.mu.Unlock()
	}
	s.cancel()
	if n, err := newFlow(s).in.WriteTo(io.Discard); err == nil {
		t.Errorf("a clean end after %d bytes", n)
	}
}

// Whoever asks without reading the answers, or sends more than he may, is thrown out.
func TestH2Limits(t *testing.T) {
	for name, send := range map[string]func(net.Conn) error{
		"pings": func(c net.Conn) error {
			b := bytes.Repeat(appendH2Frame(nil, h2Ping, 0, 0, make([]byte, 8)), 1000)
			for {
				if _, err := c.Write(b); err != nil {
					return err
				}
			}
		},
		"data": func(c net.Conn) error {
			var block bytes.Buffer
			_ = hpack.NewEncoder(&block).WriteField(hpack.HeaderField{Name: ":method", Value: "POST"})
			if _, err := c.Write(appendH2Frame(nil, h2Headers, h2EndHeaders, 1, block.Bytes())); err != nil {
				return err
			}
			b := appendH2Frame(nil, h2Data, 0, 1, make([]byte, 16<<10))
			for {
				if _, err := c.Write(b); err != nil {
					return err
				}
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			a, b := tcpPair(t)
			server := newH2Conn(b, &batchConn{Conn: b}, false, serverWindows)
			server.accept = func(*h2Stream, []hpack.HeaderField) {}
			go server.run(nil)
			t.Cleanup(func() { server.Close() })
			gone := make(chan error, 1)
			go func() { gone <- send(a) }()
			select {
			case <-gone:
			case <-time.After(10 * time.Second):
				t.Error("still there")
			}
		})
	}
}

// What comes after a break is dropped, so its end must not look like the end of the data.
func TestH2EndAfterBreak(t *testing.T) {
	h := newFed(nil, true)
	h.mu.Lock()
	s := h.stream(1)
	h.mu.Unlock()
	h.fail(io.ErrUnexpectedEOF)
	c := newChunk()
	h.deliver(s, c, c.b[:100], 0, true)
	if _, err := s.take(nil); err == nil || err == io.EOF {
		t.Errorf("a clean end: %v", err)
	}
}
