package placebo

import (
	"bytes"
	"io"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"
)

const site443 = "203.0.113.5:443"

func worldWithSite(t *testing.T, serve func(net.Conn)) *world {
	w := newWorld(t, nil)
	w.sites[site443] = listener443(t, serve)
	return w
}

// record is a TLS record of a handshake.
func record(size int) []byte {
	return append([]byte{22, 3, 1, byte(size >> 8), byte(size)}, bytes.Repeat([]byte{7}, size)...)
}

// listener443 is a site that passes what comes to the test.
func listener443(t *testing.T, serve func(net.Conn)) string {
	ln := listen(t)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); serve(c) }()
		}
	}()
	return ln.Addr().String()
}

func TestGreeting(t *testing.T) {
	hello := record(1700)
	for name, c := range map[string]struct {
		sent  []byte
		hello bool
	}{
		"a handshake":         {hello, true},
		"with more behind it": {append(slices.Clone(hello), "early data"...), true},
		"cut":                 {hello[:900], false},
		"not TLS":             {[]byte("GET / HTTP/1.1\r\n\r\n"), false},
		"one byte":            {[]byte{5}, false},
		"nothing":             {nil, false},
	} {
		for _, slow := range []bool{false, true} {
			r, w := net.Pipe()
			go func() {
				var from io.Reader = bytes.NewReader(c.sent)
				if slow {
					from = iotest.OneByteReader(from)
				}
				_, _ = io.Copy(w, struct{ io.Reader }{from})
				w.Close()
			}()
			g := greet(r)
			<-g.ready
			if (g.hello > 0) != c.hello {
				t.Errorf("%s: handshake %v", name, g.hello)
			}
			if got, err := io.ReadAll(g); err != nil || !bytes.Equal(got, c.sent) {
				t.Errorf("%s: %d bytes of %d, %v", name, len(got), len(c.sent), err)
			}
		}
	}
}

func TestEarlyHandshake(t *testing.T) {
	w := worldWithSite(t, func(c net.Conn) {
		got, _ := io.ReadAll(c)
		_, _ = c.Write(got)
	})
	for _, data := range [][]byte{record(600), append(record(5000), bytes.Repeat([]byte("x"), 300<<10)...), []byte("plain"), nil} {
		c := w.connect(t, site443)
		go func() { _, _ = c.Write(data); _ = c.CloseWrite() }()
		if got, err := io.ReadAll(c); err != nil || !bytes.Equal(got, data) {
			t.Errorf("%d bytes of %d, %v", len(got), len(data), err)
		}
		c.Close()
	}
}

func TestServerSpeaksFirstOn443(t *testing.T) {
	w := worldWithSite(t, func(c net.Conn) { _, _ = c.Write([]byte("220 hello")) })
	c := w.connect(t, site443)
	defer c.Close()
	if got, err := io.ReadAll(c); err != nil || string(got) != "220 hello" {
		t.Errorf("%q %v", got, err)
	}
}

// A handshake that went into a frozen connection is repeated. Anything else must
// reach the site once, whatever happens.
func TestEarlyDuringFreeze(t *testing.T) {
	for name, data := range map[string][]byte{"handshake": record(600), "plain": []byte("POST /pay")} {
		seen := make(chan []byte, 10)
		w := worldWithSite(t, func(c net.Conn) {
			buf := make([]byte, 2000)
			n, _ := io.ReadAtLeast(c, buf, len(data))
			seen <- buf[:n]
			_, _ = c.Write([]byte("ok"))
		})
		if err := w.roundTrip(t, echoServer(t), 10); err != nil {
			t.Fatal(err)
		}
		w.paths[0].frozen.Store(true)
		c := w.connect(t, site443)
		_, _ = c.Write(data)
		if got, err := io.ReadAll(c); err != nil || string(got) != "ok" {
			t.Errorf("%s: %q %v", name, got, err)
		}
		c.Close()
		if n := len(seen); n != 1 || !bytes.Equal(<-seen, data) {
			t.Errorf("%s: came %d times", name, n)
		}
	}
}

// A refused site is an error for the application, not an empty page.
func TestRefused443(t *testing.T) {
	dead := listen(t)
	dead.Close()
	w := newWorld(t, nil)
	w.sites[site443] = dead.Addr().String()
	c := w.connect(t, site443)
	defer c.Close()
	_, _ = c.Write(record(100))
	if got, err := io.ReadAll(c); err == nil || !strings.Contains(err.Error(), "reset") {
		t.Errorf("%q %v", got, err)
	}
}

// The next address does not wait until a silent one gives up.
func TestSlowAddressIsOvertaken(t *testing.T) {
	w := newWorld(t, func(_ *ServerConfig, _ *ClientConfig, tm *ClientTuning) {
		tm.Connect, tm.Hurry = 10*time.Second, 200*time.Millisecond
	})
	w.paths[0].frozen.Store(true)
	start := time.Now()
	if err := w.roundTrip(t, echoServer(t), 10); err != nil || time.Since(start) > 2*time.Second {
		t.Errorf("%v after %v", err, time.Since(start))
	}
	if got := w.pool.addresses(false)[0]; got != w.cl.Addresses[1] {
		t.Error("the silent address is still the first")
	}
}

// Data behind the handshake must not go early: it could reach the site twice.
func TestOnlyHandshakeGoesEarly(t *testing.T) {
	var paid atomic.Int32
	w := worldWithSite(t, func(c net.Conn) {
		buf := make([]byte, 2000)
		for n := 0; ; {
			k, err := c.Read(buf[n:])
			n += k
			if bytes.Contains(buf[:n], []byte("POST /pay")) {
				paid.Add(1)
				_, _ = c.Write([]byte("ok"))
				return
			}
			if err != nil {
				return
			}
		}
	})
	if err := w.roundTrip(t, echoServer(t), 10); err != nil {
		t.Fatal(err)
	}
	w.paths[0].deaf.Store(true) // what the client sends still arrives
	c := w.connect(t, site443)
	defer c.Close()
	_, _ = c.Write(append(record(600), "POST /pay"...))
	if got, err := io.ReadAll(c); err != nil || string(got) != "ok" || paid.Load() != 1 {
		t.Errorf("%q %v, paid %d times", got, err, paid.Load())
	}
}
