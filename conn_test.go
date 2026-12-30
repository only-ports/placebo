package placebo

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

func dialEcho(t *testing.T, w *world) net.Conn {
	t.Helper()
	ln := listen(t)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	c, err := w.client.DialContext(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func TestReadDeadline(t *testing.T) {
	c := dialEcho(t, newWorld(t, nil))
	buf := make([]byte, 100)
	for range 3 { // a timeout loses nothing
		start := time.Now()
		_ = c.SetReadDeadline(start.Add(50 * time.Millisecond))
		if _, err := c.Read(buf); !errors.Is(err, os.ErrDeadlineExceeded) || time.Since(start) > time.Second {
			t.Fatalf("%v after %v", err, time.Since(start))
		}
		_ = c.SetReadDeadline(time.Time{})
		if _, err := c.Write([]byte("hello")); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(c, buf[:5]); err != nil || string(buf[:5]) != "hello" {
			t.Fatalf("%q %v", buf[:5], err)
		}
	}
	// A deadline reaches a read that is already waiting.
	time.AfterFunc(50*time.Millisecond, func() { _ = c.SetReadDeadline(time.Unix(1, 0)) })
	if _, err := c.Read(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Error(err)
	}
}

func TestWriteDeadline(t *testing.T) {
	w := newWorld(t, func(_ *ServerConfig, _ *ClientConfig, tm *ClientTuning) { tm.Silence = time.Minute })
	ln := listen(t) // never reads
	c, err := w.client.DialContext(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	start := time.Now()
	_ = c.SetWriteDeadline(start.Add(500 * time.Millisecond))
	if _, err := c.Write(make([]byte, 64<<20)); !errors.Is(err, os.ErrDeadlineExceeded) || time.Since(start) > 3*time.Second {
		t.Errorf("%v after %v", err, time.Since(start))
	}
}

func TestCloseEndsRead(t *testing.T) {
	c := dialEcho(t, newWorld(t, nil))
	time.AfterFunc(50*time.Millisecond, func() { c.Close() })
	done := make(chan error, 1)
	go func() { _, err := c.Read(make([]byte, 10)); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("read something after the end")
		}
	case <-time.After(2 * time.Second):
		t.Error("a read outlives its connection")
	}
}

func TestDialUDP(t *testing.T) {
	c, err := newWorld(t, nil).client.DialContext(t.Context(), "udp", echoUDP(t, 'a'))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	for _, sent := range []string{"one", "", "three"} {
		_, _ = c.Write([]byte(sent))
	}
	buf := make([]byte, 100)
	for _, want := range []string{"aone", "a", "at"} {
		short := buf
		if want == "at" {
			short = buf[:2] // the rest of the datagram is lost, like with a socket
		}
		if n, err := c.Read(short); err != nil || string(short[:n]) != want {
			t.Errorf("%q instead of %q, %v", short[:n], want, err)
		}
	}
	if _, err := c.Write(make([]byte, maxFrameData+1)); err == nil {
		t.Error("a datagram that does not fit was accepted")
	}
	_, _ = c.Write([]byte("on"))
	if n, err := c.Read(buf); err != nil || !bytes.Equal(buf[:n], []byte("aon")) {
		t.Errorf("%q %v", buf[:n], err)
	}
}

func TestCheck(t *testing.T) {
	w := newWorld(t, nil)
	for _, size := range []int{0, 1, 100 << 10, maxCheck} {
		if took, err := w.client.Check(t.Context(), size); err != nil || took <= 0 {
			t.Errorf("%d bytes: %v %v", size, took, err)
		}
	}
	if _, err := w.client.Check(t.Context(), maxCheck+1); err == nil {
		t.Error("more than a server gives")
	}
}

// received tells how much of data came to a target and how it ended.
type received struct {
	n   int64
	err error
}

func sink(t *testing.T) (string, <-chan received) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	got := make(chan received, 1)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n, err := io.Copy(io.Discard, c)
			c.Close()
			got <- received{n, err}
		}
	}()
	return ln.Addr().String(), got
}

func TestCloseDeliversWhatWasWritten(t *testing.T) {
	w := newWorld(t, nil)
	address, got := sink(t)
	for _, size := range []int{0, 10, 100_000, 1_000_000} {
		for range 10 {
			c, err := w.client.DialContext(t.Context(), "tcp", address)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c.Write(make([]byte, size)); err != nil {
				t.Fatal(err)
			}
			c.Close()
			if r := <-got; r.n != int64(size) || r.err != nil {
				t.Fatalf("%d bytes of %d, %v", r.n, size, r.err)
			}
			if _, err := c.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
				t.Errorf("a write after the end: %v", err)
			}
		}
	}
}

func TestBreakIsSeenByTarget(t *testing.T) {
	w := newWorld(t, nil)
	address, got := sink(t)
	c, err := w.client.DialContext(t.Context(), "tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte("a half"))
	_ = c.(interface{ SetLinger(int) error }).SetLinger(0)
	c.Close()
	if r := <-got; r.err == nil {
		t.Error("the target sees a clean end")
	}

	// The same for an application behind Splice.
	near, far := tcpPair(t)
	go func() { _ = w.client.Splice(t.Context(), far, "tcp", address) }()
	_, _ = near.Write([]byte("a half"))
	time.Sleep(100 * time.Millisecond)
	_ = near.SetLinger(0)
	near.Close()
	if r := <-got; r.err == nil {
		t.Error("the target sees a clean end of an application that crashed")
	}
}

func tcpPair(t *testing.T) (near, far *net.TCPConn) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	a, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	b, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close(); b.Close() })
	return a.(*net.TCPConn), b.(*net.TCPConn)
}

// Closing in the middle of a download must not let the rest of it come.
func TestCloseStopsDownload(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, zeroBytes{})
	}()
	c, err := newWorld(t, nil).client.DialContext(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, make([]byte, 100<<10)); err != nil {
		t.Fatal(err)
	}
	c.Close()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Error("the download goes on for nobody")
	}
}

// Close must not wait for a Write that waits for a target that does not read.
func TestCloseDuringBlockedWrite(t *testing.T) {
	w := newWorld(t, nil)
	c, err := w.client.DialContext(t.Context(), "tcp", silentServer(t))
	if err != nil {
		t.Fatal(err)
	}
	written := make(chan struct{})
	go func() {
		defer close(written)
		for {
			if _, err := c.Write(make([]byte, 1<<20)); err != nil {
				return
			}
		}
	}()
	time.Sleep(500 * time.Millisecond) // until everything is full
	start := time.Now()
	c.Close()
	if d := time.Since(start); d > time.Second {
		t.Errorf("it took %v", d)
	}
	select {
	case <-written:
	case <-time.After(3 * time.Second):
		t.Error("the writer still waits")
	}
}
