package placebo

import (
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2/hpack"

	quic "github.com/only-ports/placebo/internal/uquic"
	"github.com/only-ports/placebo/internal/uquic/http3"
)

// usual is an ordinary server of Go with the same site and certificate.
func usual(t *testing.T, w *world) string {
	t.Helper()
	ln := listen(t)
	s := &http.Server{ErrorLog: log.New(io.Discard, "", 0), Handler: http.HandlerFunc(emptySite), TLSConfig: &tls.Config{GetCertificate: w.server.cfg.TLS.GetCertificate}}
	go func() { _ = s.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { s.Close() })
	return ln.Addr().String()
}

// visit sends the parts one after the other and returns the frames that come back.
func visit(t *testing.T, address string, parts ...[]byte) string {
	t.Helper()
	c, err := tls.Dial("tcp", address, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}, ServerName: "site.test"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var got []string
	read := func(wait time.Duration) bool {
		for {
			_ = c.SetReadDeadline(time.Now().Add(wait))
			head := make([]byte, h2Head)
			if _, err := io.ReadFull(c, head); err != nil {
				if !errors.Is(err, io.EOF) && !strings.Contains(err.Error(), "timeout") {
					got = append(got, "broken")
				} else if errors.Is(err, io.EOF) {
					got = append(got, "end")
				}
				return strings.Contains(err.Error(), "timeout")
			}
			p := make([]byte, int(head[0])<<16|int(head[1])<<8|int(head[2]))
			_, _ = io.ReadFull(c, p)
			if head[3] == h2Headers { // the date changes
				fields, _ := hpack.NewDecoder(4096, nil).DecodeFull(p)
				p = nil
				for _, f := range fields {
					if f.Name != "date" {
						p = fmt.Append(p, f.Name, "=", f.Value, ";")
					}
				}
			}
			got = append(got, fmt.Sprintf("%d/%d/%x %q", head[3], head[4], head[5:], p))
		}
	}
	for _, p := range parts {
		_, _ = c.Write(p)
		if !read(visitWait) {
			break
		}
	}
	// Some things are a matter of chance in every server of Go: how many settings one
	// acknowledgement stands for, whether it comes before the window of the greeting, which
	// has a test of its own, and whether the greeting still goes out before the end.
	for i := 2; i < len(got) && strings.HasPrefix(got[i-1], "4/1/"); i++ {
		if strings.HasPrefix(got[i], "8/0/") {
			window := got[i]
			got = slices.Insert(slices.Delete(got, i, i+1), 1, window)
			break
		}
	}
	got = slices.CompactFunc(got, func(a, b string) bool { return a == b && strings.HasPrefix(a, "4/1/") })
	if len(got) == 2 && got[1] == "end" {
		got = got[1:]
	}
	return strings.Join(got, "\n")
}

// Whoever has no key must not be able to tell the server from an ordinary one, whatever
// he sends.
func TestStrangerSeesUsualServer(t *testing.T) {
	w := newWorld(t, nil)
	ours, plain := w.paths[0].ln.Addr().String(), usual(t, w)
	var block bytes.Buffer
	request := func(method string, id uint32, flags byte) []byte {
		block.Reset()
		enc := hpack.NewEncoder(&block)
		for _, f := range [][2]string{{":method", method}, {":scheme", "https"}, {":authority", "site.test"}, {":path", "/"}, {"cookie", "sid=AAAA"}} {
			_ = enc.WriteField(hpack.HeaderField{Name: f[0], Value: f[1]})
		}
		return appendH2Frame(nil, h2Headers, h2EndHeaders|flags, id, block.Bytes())
	}
	hello := appendH2Frame([]byte(h2Preface), h2Settings, 0, 0, nil)
	join := func(b ...[]byte) []byte { return bytes.Join(b, nil) }
	for name, parts := range map[string][][]byte{
		"nothing":               {nil},
		"a site":                {hello, request("GET", 1, h2End), request("GET", 3, h2End)},
		"all at once":           {join(hello, request("GET", 1, h2End))},
		"a post without an end": {hello, request("POST", 1, 0), appendH2Frame(nil, h2Data, h2End, 1, make([]byte, 100))},
		"pings":                 {hello, appendH2Frame(nil, h2Ping, 0, 0, make([]byte, 8)), request("GET", 1, h2End), appendH2Frame(nil, h2Ping, 0, 0, make([]byte, 8))},
		"many settings":         {hello, bytes.Repeat(appendH2Frame(nil, h2Settings, 0, 0, nil), 20), request("GET", 1, h2End)},
		"a window of zero":      {hello, appendH2Frame(nil, h2WindowUpdate, 0, 0, make([]byte, 4))},
		"a wrong stream":        {hello, request("GET", 2, h2End)},
		"data first":            {hello, appendH2Frame(nil, h2Data, 0, 1, make([]byte, 10))},
		"a large frame":         {hello, appendH2Frame(nil, h2Data, 0, 1, make([]byte, 100<<10))},
		"an unknown frame":      {hello, appendH2Frame(nil, 0xfa, 0, 0, make([]byte, 10)), request("GET", 1, h2End)},
		"no preface":            {[]byte("GET / HTTP/1.1\r\nHost: site.test\r\n\r\n")},
		"garbage":               {bytes.Repeat([]byte{0xff}, 100)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			// What it says first goes in one order or another, by chance. So whatever ours says,
			// the usual one has to say too sometimes.
			usually := map[string]bool{}
			for range 5 {
				got := visit(t, ours, parts...)
				for range 60 {
					if usually[got] {
						break
					}
					usually[visit(t, plain, parts...)] = true
				}
				if !usually[got] {
					t.Fatalf("ours:\n%s\nthe usual one never says so, but:\n%s", got, strings.Join(slices.Collect(maps.Keys(usually)), "\nor\n"))
				}
			}
		})
	}
}

// The usual server answers to the settings before or after it has given a window, as it
// happens. One order can be as rare as one in some hundred, but ours must have both too.
func TestStrangerSeesAnyOrder(t *testing.T) {
	w := newWorld(t, nil)
	hello := appendH2Frame([]byte(h2Preface), h2Settings, 0, 0, nil)
	orders := func(address string) int {
		var mu sync.Mutex
		var wg sync.WaitGroup
		seen := map[string]bool{}
		for range 16 {
			wg.Go(func() {
				for range 200 {
					o := firstWords(t, address, hello)
					mu.Lock()
					seen[o] = true
					enough := len(seen) > 1
					mu.Unlock()
					if enough || t.Failed() {
						return
					}
				}
			})
		}
		wg.Wait()
		return len(seen)
	}
	if orders(usual(t, w)) < 2 {
		t.Skip("the usual server has only one order here")
	}
	if orders(w.paths[0].ln.Addr().String()) < 2 {
		t.Error("it is always the same, the usual server is not so")
	}
}

// firstWords returns the kinds and flags of the first three frames.
func firstWords(t *testing.T, address string, hello []byte) string {
	c, err := tls.Dial("tcp", address, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}, ServerName: "site.test"})
	if err != nil {
		t.Error(err)
		return ""
	}
	defer c.Close()
	_, _ = c.Write(hello)
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	var got []byte
	for range 3 {
		head := make([]byte, h2Head)
		if _, err := io.ReadFull(c, head); err != nil {
			t.Error(err)
			return ""
		}
		_, _ = io.CopyN(io.Discard, c, int64(head[0])<<16|int64(head[1])<<8|int64(head[2]))
		got = append(got, head[3], head[4])
	}
	return string(got)
}

// In HTTP/3 the first thing a stranger learns are the transport parameters.
func TestStrangerSeesUsualHTTP3(t *testing.T) {
	w, r := quicWorld(t, nil)
	ln, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &http3.Server{Handler: http.HandlerFunc(emptySite), EnableDatagrams: true, TLSConfig: quicTLS(&tls.Config{GetCertificate: w.server.cfg.TLS.GetCertificate})}
	go func() { _ = s.Serve(ln) }()
	t.Cleanup(func() { s.Close() })
	see := func(address string) string {
		c, err := quic.DialAddr(t.Context(), address, &utls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}, ServerName: "site.test"}, &quic.Config{EnableDatagrams: true})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.CloseWithError(0, "") }()
		return c.PeerParameters()
	}
	if a, b := see(r.c.LocalAddr().String()), see(ln.LocalAddr().String()); a != b {
		t.Errorf("ours: %s, the usual one: %s", a, b)
	}
}

// Settings without an end must not pile up.
func TestStrangerCanNotFillMemory(t *testing.T) {
	f := &front{}
	f.start = true
	for range 100 {
		f.buf = append(f.buf, appendH2Frame(nil, h2Settings, 0, 0, nil)...)
	}
	f.look()
	if len(f.settings) > 10 || !f.open {
		t.Errorf("%d settings are kept, open %v", len(f.settings), f.open)
	}
}

// visitWait is how long a server may think.
const visitWait = 60 * time.Millisecond
