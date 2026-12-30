package placebo

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// world is a server that two paths lead to, a client, and an application behind it.
type world struct {
	client *Client
	server *Server
	pool   *pool
	paths  []*relay
	cl     ClientConfig
	door   string // connections to it go through the client

	mu     sync.Mutex
	target string
	events []Event // of the client
	sites  map[string]string
}

func newWorld(t *testing.T, change func(*ServerConfig, *ClientConfig, *ClientTuning)) *world {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := PinOfKey(key)
	if err != nil {
		t.Fatal(err)
	}
	w := &world{sites: map[string]string{}}
	access := Access{Name: "phone", Key: NewKey()}
	srv := ServerConfig{TLS: &tls.Config{GetCertificate: SelfSigned(key, "site.test")}, Access: []Access{access},
		Dial: func(ctx context.Context, _, network, address string) (net.Conn, error) {
			if real, ok := w.sites[address]; ok {
				address = real
			}
			return new(net.Dialer).DialContext(ctx, network, address)
		}}
	tm := ClientTuning{Connect: time.Second, Hurry: 500 * time.Millisecond, HurryQUIC: 500 * time.Millisecond, Silence: 200 * time.Millisecond, Ping: 200 * time.Millisecond,
		Penalty: time.Minute, KeepQUIC: time.Minute, Idle: time.Minute, Spacing: 0, Tick: 20 * time.Millisecond,
		Pause: 500 * time.Millisecond, Heavy: 256 << 10, HeavyQUIC: 256 << 10, Doubt: 200 * time.Millisecond, Again: 20 * time.Millisecond}
	ctx, cancel := context.WithCancel(context.Background())
	cl := ClientConfig{Name: "site.test", Key: access.Key, Pin: pin, Browser: BrowserChrome, Tuning: &tm,
		Event: func(e Event) {
			w.mu.Lock()
			w.events = append(w.events, e)
			w.mu.Unlock()
			if ctx.Err() == nil {
				t.Logf("%+v", e)
			}
		}}
	if change != nil {
		change(&srv, &cl, &tm)
	}
	if w.server, err = NewServer(srv); err != nil {
		t.Fatal(err)
	}
	ln := listen(t)
	go func() { _ = w.server.Serve(ln) }()
	for range 2 {
		r := newRelay(t, ln.Addr().String())
		w.paths = append(w.paths, r)
		cl.Addresses = append(cl.Addresses, r.ln.Addr().String())
	}
	w.cl = cl
	if w.client, err = NewClient(cl); err != nil {
		t.Fatal(err)
	}
	w.cl.Connections = w.client.cfg.Connections
	w.pool = w.client.pool
	door := listen(t)
	w.door = door.Addr().String()
	go w.open(ctx, door)
	t.Cleanup(func() { cancel(); w.client.Close(); w.server.Close() })
	return w
}

// open hands everything that comes through the door over to the client.
func (w *world) open(ctx context.Context, door net.Listener) {
	for {
		c, err := door.Accept()
		if err != nil {
			return
		}
		w.mu.Lock()
		target := w.target
		w.mu.Unlock()
		go func() {
			defer c.Close()
			if err := w.client.Splice(ctx, c, "tcp", target); err != nil {
				_ = c.(*net.TCPConn).SetLinger(0)
			}
		}()
	}
}

func (w *world) happened(kind EventKind) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.ContainsFunc(w.events, func(e Event) bool { return e.Kind == kind })
}

// connect is what an application does. It does not notice the client.
func (w *world) connect(t *testing.T, target string) *net.TCPConn {
	t.Helper()
	w.mu.Lock()
	w.target = target
	w.mu.Unlock()
	c, err := net.Dial("tcp", w.door)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	return c.(*net.TCPConn)
}

func (w *world) roundTrip(t *testing.T, target string, size int) error {
	t.Helper()
	c, err := w.client.DialContext(t.Context(), "tcp", target)
	if err != nil {
		return err
	}
	defer c.Close()
	data := make([]byte, size)
	_, _ = rand.Read(data)
	written := make(chan string, 1)
	go func() {
		n, err := c.Write(data)
		written <- fmt.Sprintf("%d bytes written, %v, then %v", n, err, c.(*conn).CloseWrite())
	}()
	got, err := io.ReadAll(c)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, data) {
		same := 0
		for same < min(len(got), len(data)) && got[same] == data[same] {
			same++
		}
		return fmt.Errorf("%d bytes came back of %d, the first %d are right; %s", len(got), len(data), same, <-written)
	}
	return nil
}

func (w *world) dial(ctx context.Context, target string) (*stream, error) {
	r, err := newRequest("tcp", target)
	if err != nil {
		return nil, err
	}
	return w.client.open(ctx, r, nil)
}

// relay is a network path that can silently stop passing data, like the freeze
// measured with dpiprobe: TCP still connects, nothing else gets through.
type relay struct {
	ln     net.Listener
	to     string
	frozen atomic.Bool
	shut   atomic.Bool  // cuts new connections
	deaf   atomic.Bool  // loses the answers only
	lag    atomic.Int64 // milliseconds that the answers take longer
	conns  atomic.Int32
}

func newRelay(t *testing.T, upstream string) *relay {
	t.Helper()
	r := &relay{ln: listen(t), to: upstream}
	go func() {
		for {
			c, err := r.ln.Accept()
			if err != nil {
				return
			}
			r.conns.Add(1)
			if r.shut.Load() {
				c.Close()
				continue
			}
			s, err := net.Dial("tcp", upstream)
			if err != nil {
				c.Close()
				continue
			}
			pass := func(dst, src net.Conn) {
				defer dst.Close()
				buf := make([]byte, 32<<10)
				for {
					n, err := src.Read(buf)
					if err != nil {
						return
					}
					if r.frozen.Load() || src == s && r.deaf.Load() {
						continue
					}
					if src == s {
						time.Sleep(time.Duration(r.lag.Load()) * time.Millisecond)
					}
					if _, err := dst.Write(buf[:n]); err != nil {
						return
					}
				}
			}
			go pass(c, s)
			go pass(s, c)
		}
	}()
	return r
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

// echoServer returns everything after the client finishes sending.
func echoServer(t *testing.T) string {
	ln := listen(t)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				data, _ := io.ReadAll(c)
				_, _ = c.Write(data)
			}()
		}
	}()
	return ln.Addr().String()
}
